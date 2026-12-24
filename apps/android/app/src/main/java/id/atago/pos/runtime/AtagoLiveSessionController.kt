package id.atago.pos.runtime

import id.atago.pos.ffi.FfiOutboxDrainStatus
import id.atago.pos.ffi.NativeAtagoEngineAdapter
import id.atago.pos.ffi.NativeLiveEngineBridge
import id.atago.pos.ffi.FfiSessionLockReason
import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.security.DeviceSecretStoragePort
import id.atago.pos.security.MonotonicClockPort
import java.io.File
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Single authoritative runtime state observed by `SessionGateRouter`.
 * Strictly zero mock data; reflects live disk enrollment & Rust FFI engine state.
 */
data class SessionGateState(
  val nativeLibraryLoaded: Boolean = false,
  val enrollmentState: EnrollmentDiskState = EnrollmentDiskState.UNENROLLED,
  val vaultStatus: FfiVaultStatus = FfiVaultStatus.NOT_PROVISIONED,
  val lockReason: FfiSessionLockReason? = null,
  val storeName: String = "",
  val activeActorIdHex: String? = null,
  val activeShift: ActiveShiftSummary? = null,
  val actorSlots: List<ActorSlotSummary> = emptyList(),
  val outboxDrain: FfiOutboxDrainStatus = FfiOutboxDrainStatus(),
  val pendingDirectDraft: DirectStoreDraft? = null,
  val pendingClaimCode: String? = null,
  val claimPreview: ClaimPreview? = null,
  val pendingRecoveryCode56: String? = null,
  val pendingJoinPreview: JoinPreview? = null,
  val storeReceiptProfile: StoreReceiptProfile = StoreReceiptProfile(),
  val draftStoreAddress: String = "",
  val draftLogoPath: String? = null,
  val serverConfigured: Boolean = false,
  val isBusy: Boolean = false,
  val errorMessage: String? = null,
  val infoMessage: String? = null,
)

/**
 * App-wide live session controller coordinating `FfiOnboardingHandle` + `FfiLiveEngineHandle`
 * entirely off the UI main thread (`Dispatchers.IO`) with idle timeout enforcement.
 */
class AtagoLiveSessionController(
  private val vaultDir: File,
  private val metadataStore: VaultMetadataStore,
  private val secretBridge: DeviceSecretStoragePort,
  private val clockBridge: MonotonicClockPort,
  private val onboardingPort: LiveOnboardingPort =
    NativeRuntimeBootstrap.createLiveOnboardingPort(
      vaultDir = vaultDir,
      metadataStore = metadataStore,
      secretBridge = secretBridge,
    ),
  private val gateEnginePort: LiveGateEnginePort =
    NativeRuntimeBootstrap.createLiveGateEnginePort(
      vaultDir = vaultDir,
      metadataStore = metadataStore,
      secretBridge = secretBridge,
      clockBridge = clockBridge,
    ),
  private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
  private val promoteDraftLogo: (String?) -> String? = { it },
) {
  private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
  private var idlePollJob: Job? = null

  private val _state =
    MutableStateFlow(
      SessionGateState(
        nativeLibraryLoaded = NativeRuntimeBootstrap.isNativeReady(),
        enrollmentState = onboardingPort.enrollmentState(),
        storeName = metadataStore.load()?.storeName.orEmpty(),
        storeReceiptProfile = metadataStore.loadReceiptProfile(),
        serverConfigured = metadataStore.loadServerConfig().let {
          it.serverBaseUrl.isNotBlank() && it.spkiPinsBase64.size >= 2
        },
      )
    )
  val state: StateFlow<SessionGateState> = _state.asStateFlow()

  init {
    refreshBootstrapState()
    startIdleMonitor()
  }

  private fun loadActorSlotsResult(): Pair<List<ActorSlotSummary>, String?> =
    try {
      gateEnginePort.listActorSlots() to null
    } catch (err: Throwable) {
      emptyList<ActorSlotSummary>() to
        (err.message?.takeIf { it.isNotBlank() } ?: "Gagal memuat daftar akun perangkat.")
    }

  fun refreshBootstrapState() {
    scope.launch {
      val enrollment = onboardingPort.enrollmentState()
      val meta = metadataStore.load()
      val receiptProfile = metadataStore.loadReceiptProfile()
      val serverCfg = metadataStore.loadServerConfig()
      val (slots, slotError) =
        if (enrollment == EnrollmentDiskState.ENROLLED) {
          loadActorSlotsResult()
        } else {
          emptyList<ActorSlotSummary>() to null
        }
      val shift =
        if (enrollment == EnrollmentDiskState.ENROLLED && _state.value.vaultStatus == FfiVaultStatus.UNLOCKED) {
          runCatching { gateEnginePort.activeShiftStatus() }.getOrNull()
        } else {
          null
        }
      _state.update { current ->
        current.copy(
          enrollmentState = enrollment,
          vaultStatus =
            when {
              enrollment != EnrollmentDiskState.ENROLLED -> FfiVaultStatus.NOT_PROVISIONED
              current.vaultStatus == FfiVaultStatus.NOT_PROVISIONED -> FfiVaultStatus.LOCKED
              else -> current.vaultStatus
            },
          storeName = meta?.storeName.orEmpty(),
          storeReceiptProfile = receiptProfile,
          actorSlots = slots,
          activeShift = shift,
          serverConfigured = serverCfg.serverBaseUrl.isNotBlank() && serverCfg.spkiPinsBase64.size >= 2,
          errorMessage =
            if (enrollment == EnrollmentDiskState.ENROLLED) slotError else current.errorMessage,
        )
      }
    }
  }

  /** Metadata store backing receipt profile (logo + address) for the cashier screen. */
  val receiptMetadataStore: VaultMetadataStore
    get() = metadataStore

  /**
   * Thin cashier adapter over the already-active live engine handle (no mock engine, no second
   * handle). Returns null only when the native engine is not available on this build/device.
   */
  fun createCashierEngineAdapter(): NativeAtagoEngineAdapter? {
    val bridge = gateEnginePort as? NativeLiveEngineBridge ?: return null
    return NativeAtagoEngineAdapter(
      liveBridge = bridge,
      secretBridge = secretBridge,
      monoClockBridge = clockBridge,
    )
  }

  fun clearMessages() {
    _state.update { it.copy(errorMessage = null, infoMessage = null) }
  }

  fun setError(message: String) {
    _state.update { it.copy(errorMessage = message) }
  }

  fun saveServerConfig(serverBaseUrl: String, pin1Base64: String, pin2Base64: String) {
    val pins = listOf(pin1Base64.trim(), pin2Base64.trim()).filter { it.isNotEmpty() }
    metadataStore.saveServerConfig(ServerConnectionConfig(serverBaseUrl.trim(), pins))
    _state.update {
      it.copy(
        serverConfigured = serverBaseUrl.trim().isNotBlank() && pins.size >= 2,
        infoMessage = "Pengaturan server tersimpan.",
        errorMessage = null,
      )
    }
  }

  fun parseQrUri(rawUri: String, onParsed: (ParsedOnboardingQr) -> Unit) {
    scope.launch {
      runCatching { onboardingPort.parseOnboardingQr(rawUri) }
        .onSuccess { parsed ->
          _state.update { it.copy(errorMessage = null) }
          withContext(Dispatchers.Main) { onParsed(parsed) }
        }
        .onFailure { err ->
          _state.update { it.copy(errorMessage = err.message ?: "QR tidak dapat dibaca.") }
        }
    }
  }

  fun updateDraftLogoPath(path: String?) {
    val previous = _state.value.draftLogoPath
    if (previous != null && previous != path) {
      StoreLogoProcessor.deleteDraftLogo(previous)
    }
    _state.update { it.copy(draftLogoPath = path, errorMessage = null) }
  }

  fun clearDraftLogo() {
    val previous = _state.value.draftLogoPath
    StoreLogoProcessor.deleteDraftLogo(previous)
    _state.update {
      it.copy(
        draftLogoPath = null,
        pendingDirectDraft = it.pendingDirectDraft?.copy(logoDraftPath = null),
      )
    }
  }

  fun setDirectStoreDraft(
    storeName: String,
    industryPresetId: String,
    whatsappE164: String,
    email: String?,
    storeAddress: String = "",
    logoDraftPath: String? = _state.value.draftLogoPath,
  ): Boolean {
    val cleanStore = storeName.trim()
    val cleanPreset = industryPresetId.trim()
    val cleanWa = normalizeWhatsappE164(whatsappE164)
    val cleanEmail = email?.trim()?.ifEmpty { null }
    val cleanAddress = storeAddress.trim().take(VaultMetadataStore.MAX_STORE_ADDRESS_LENGTH)

    if (cleanStore.isEmpty()) {
      _state.update { it.copy(errorMessage = "Nama toko wajib diisi.") }
      return false
    }
    if (cleanPreset.isEmpty()) {
      _state.update { it.copy(errorMessage = "Jenis usaha toko wajib dipilih.") }
      return false
    }
    if (cleanWa == null) {
      _state.update {
        it.copy(errorMessage = "Nomor WhatsApp belum valid (gunakan format +628... atau 08...).")
      }
      return false
    }
    if (cleanEmail != null && (!cleanEmail.contains('@') || !cleanEmail.substringAfter('@').contains('.'))) {
      _state.update { it.copy(errorMessage = "Format email belum valid.") }
      return false
    }
    _state.update {
      it.copy(
        pendingDirectDraft =
          DirectStoreDraft(
            storeName = cleanStore,
            industryPresetId = cleanPreset,
            whatsappE164 = cleanWa,
            email = cleanEmail,
            storeAddress = cleanAddress,
            logoDraftPath = logoDraftPath,
          ),
        draftStoreAddress = cleanAddress,
        draftLogoPath = logoDraftPath,
        pendingClaimCode = null,
        claimPreview = null,
        storeName = cleanStore,
        errorMessage = null,
        infoMessage = null,
      )
    }
    return true
  }

  fun commitOwnerRegistration(
    ownerPinBytes: ByteArray,
    isHighValueTier: Boolean,
    onSuccess: (hasRecoveryCode: Boolean) -> Unit,
  ) {
    if (!_state.value.pendingClaimCode.isNullOrBlank()) {
      commitClaimGenesis(ownerPinBytes, isHighValueTier, onSuccess)
      return
    }
    registerStoreDirect(ownerPinBytes, isHighValueTier, onSuccess)
  }

  fun registerStoreDirect(
    ownerPinBytes: ByteArray,
    isHighValueTier: Boolean,
    onSuccess: (hasRecoveryCode: Boolean) -> Unit,
  ) {
    val draft = _state.value.pendingDirectDraft
    if (draft == null) {
      ownerPinBytes.fill(0)
      _state.update { it.copy(errorMessage = "Data pendaftaran toko belum lengkap.") }
      return
    }
    scope.launch {
      _state.update {
        it.copy(
          isBusy = true,
          errorMessage = null,
          infoMessage = "Sedang mendaftarkan toko dan menyiapkan brankas keamanan...",
        )
      }
      try {
        val result =
          onboardingPort.registerStoreDirect(
            storeName = draft.storeName,
            industryPresetId = draft.industryPresetId,
            whatsappE164 = draft.whatsappE164,
            email = draft.email,
            ownerPinBytes = ownerPinBytes,
            isHighValueTier = isHighValueTier,
          )
        val serverCfg = metadataStore.loadServerConfig()
        metadataStore.save(
          VaultBootstrapMetadata(
            tenantIdHex = result.tenantIdHex,
            deviceIdHex = result.deviceIdHex,
            storeName = result.storeName,
            serverBaseUrl = serverCfg.serverBaseUrl,
            spkiPinsBase64 = serverCfg.spkiPinsBase64,
            isHighValueTier = isHighValueTier,
          )
        )
        val committedLogoPath = promoteDraftLogo(draft.logoDraftPath)
        val committedProfile =
          StoreReceiptProfile(
            storeAddress = draft.storeAddress,
            logoPath = committedLogoPath,
          )
        metadataStore.saveReceiptProfile(committedProfile)
        val (slots, slotError) = loadActorSlotsResult()
        _state.update {
          it.copy(
            isBusy = false,
            enrollmentState = EnrollmentDiskState.ENROLLED,
            vaultStatus = FfiVaultStatus.LOCKED,
            storeName = result.storeName,
            storeReceiptProfile = committedProfile,
            actorSlots = slots,
            draftStoreAddress = "",
            draftLogoPath = null,
            pendingDirectDraft = null,
            pendingRecoveryCode56 = result.recoveryCode56,
            infoMessage = null,
            errorMessage = slotError,
          )
        }
        withContext(Dispatchers.Main) { onSuccess(result.recoveryCode56 != null) }
      } catch (err: Throwable) {
        _state.update {
          it.copy(
            isBusy = false,
            infoMessage = null,
            errorMessage = err.message ?: "Gagal mendaftarkan toko baru.",
          )
        }
      } finally {
        ownerPinBytes.fill(0)
      }
    }
  }

  fun prepareClaimGenesis(rawCode: String, onSuccess: () -> Unit) {
    scope.launch {
      _state.update { it.copy(isBusy = true, errorMessage = null, infoMessage = null) }
      runCatching {
        val normalized = onboardingPort.normalizeManualCode(rawCode)
        val preview = onboardingPort.prepareClaimGenesis(normalized)
        normalized to preview
      }.onSuccess { (code, preview) ->
        _state.update {
          it.copy(
            isBusy = false,
            pendingClaimCode = code,
            claimPreview = preview,
            storeName = preview.storeName,
          )
        }
        withContext(Dispatchers.Main) { onSuccess() }
      }.onFailure { err ->
        _state.update {
          it.copy(isBusy = false, errorMessage = err.message ?: "Gagal memeriksa kode toko.")
        }
      }
    }
  }

  fun commitClaimGenesis(
    ownerPinBytes: ByteArray,
    isHighValueTier: Boolean,
    onSuccess: (hasRecoveryCode: Boolean) -> Unit,
  ) {
    val claimCode = _state.value.pendingClaimCode
    if (claimCode.isNullOrBlank()) {
      ownerPinBytes.fill(0)
      _state.update { it.copy(errorMessage = "Kode aktivasi toko belum tersedia.") }
      return
    }
    scope.launch {
      _state.update { it.copy(isBusy = true, errorMessage = null) }
      try {
        val result =
          onboardingPort.commitClaimGenesis(
            claimCode = claimCode,
            ownerPinBytes = ownerPinBytes,
            isHighValueTier = isHighValueTier,
          )
        val serverCfg = metadataStore.loadServerConfig()
        metadataStore.save(
          VaultBootstrapMetadata(
            tenantIdHex = result.tenantIdHex,
            deviceIdHex = result.deviceIdHex,
            storeName = result.storeName,
            serverBaseUrl = serverCfg.serverBaseUrl,
            spkiPinsBase64 = serverCfg.spkiPinsBase64,
            isHighValueTier = isHighValueTier,
          )
        )
        val draftLogo = _state.value.draftLogoPath
        val draftAddr = _state.value.draftStoreAddress
        val committedLogoPath = promoteDraftLogo(draftLogo)
        val committedProfile =
          if (draftAddr.isNotBlank() || committedLogoPath != null) {
            StoreReceiptProfile(storeAddress = draftAddr, logoPath = committedLogoPath).also {
              metadataStore.saveReceiptProfile(it)
            }
          } else {
            metadataStore.loadReceiptProfile()
          }
        val (slots, slotError) = loadActorSlotsResult()
        _state.update {
          it.copy(
            isBusy = false,
            enrollmentState = EnrollmentDiskState.ENROLLED,
            vaultStatus = FfiVaultStatus.LOCKED,
            storeName = result.storeName,
            storeReceiptProfile = committedProfile,
            actorSlots = slots,
            draftStoreAddress = "",
            draftLogoPath = null,
            pendingClaimCode = null,
            pendingRecoveryCode56 = result.recoveryCode56,
            errorMessage = slotError,
          )
        }
        withContext(Dispatchers.Main) { onSuccess(result.recoveryCode56 != null) }
      } catch (err: Throwable) {
        _state.update {
          it.copy(isBusy = false, errorMessage = err.message ?: "Gagal mengaktifkan toko.")
        }
      } finally {
        ownerPinBytes.fill(0)
      }
    }
  }

  fun acknowledgeRecoveryCodeShown() {
    _state.update { it.copy(pendingRecoveryCode56 = null) }
  }

  fun submitJoinRequest(rawJoinCode: String, displayName: String, onSuccess: () -> Unit) {
    scope.launch {
      _state.update { it.copy(isBusy = true, errorMessage = null) }
      runCatching {
        val normalized = onboardingPort.normalizeManualCode(rawJoinCode)
        val preview = onboardingPort.prepareJoinEnrollment(normalized)
        onboardingPort.submitJoinEnrollment(normalized, displayName.trim())
        preview
      }.onSuccess { preview ->
        _state.update {
          it.copy(
            isBusy = false,
            enrollmentState = EnrollmentDiskState.PENDING_JOIN,
            pendingJoinPreview = preview,
            infoMessage = "Permintaan gabung dikirim. Menunggu persetujuan pemilik.",
          )
        }
        withContext(Dispatchers.Main) { onSuccess() }
      }.onFailure { err ->
        _state.update {
          it.copy(isBusy = false, errorMessage = err.message ?: "Gagal mengirim permintaan gabung.")
        }
      }
    }
  }

  fun pollJoinApproval(cashierPinBytes: ByteArray, onApproved: () -> Unit) {
    scope.launch {
      _state.update { it.copy(isBusy = true, errorMessage = null) }
      try {
        val result = onboardingPort.pollJoinEnrollmentStatus(cashierPinBytes)
        when (result.status) {
          JoinPollStatus.APPROVED -> {
            val (slots, slotError) = loadActorSlotsResult()
            _state.update {
              it.copy(
                isBusy = false,
                enrollmentState = EnrollmentDiskState.ENROLLED,
                vaultStatus = FfiVaultStatus.LOCKED,
                actorSlots = slots,
                infoMessage = "Akses disetujui pemilik. Silakan buka kunci kasir.",
                errorMessage = slotError,
              )
            }
            withContext(Dispatchers.Main) { onApproved() }
          }
          JoinPollStatus.PENDING_OWNER_APPROVAL ->
            _state.update {
              it.copy(isBusy = false, infoMessage = "Masih menunggu persetujuan pemilik toko.")
            }
          JoinPollStatus.REJECTED ->
            _state.update {
              it.copy(isBusy = false, errorMessage = "Permintaan ditolak oleh pemilik toko.")
            }
          JoinPollStatus.EXPIRED ->
            _state.update {
              it.copy(isBusy = false, errorMessage = "Kode gabung sudah kedaluwarsa. Minta QR baru.")
            }
        }
      } catch (err: Throwable) {
        _state.update {
          it.copy(isBusy = false, errorMessage = err.message ?: "Gagal memeriksa status persetujuan.")
        }
      } finally {
        cashierPinBytes.fill(0)
      }
    }
  }

  fun unlockWithPin(actorIdHex: String, pinBytes: ByteArray, onUnlocked: () -> Unit) {
    scope.launch {
      _state.update { it.copy(isBusy = true, errorMessage = null) }
      try {
        val view = gateEnginePort.unlockWithPin(pinBytes, actorIdHex)
        val activeShift = runCatching { gateEnginePort.activeShiftStatus() }.getOrNull()
        _state.update {
          it.copy(
            isBusy = false,
            vaultStatus = view.vaultStatus,
            lockReason = view.lockReason,
            activeActorIdHex = view.activeActorIdHex ?: actorIdHex,
            activeShift = activeShift,
            errorMessage = null,
          )
        }
        withContext(Dispatchers.Main) { onUnlocked() }
      } catch (err: Throwable) {
        _state.update {
          it.copy(isBusy = false, errorMessage = err.message ?: "PIN tidak cocok atau brankas terkunci.")
        }
      } finally {
        pinBytes.fill(0)
      }
    }
  }

  fun openShift(openingCashMinor: Long, onOpened: () -> Unit) {
    scope.launch {
      if (_state.value.activeShift != null) {
        _state.update {
          it.copy(
            isBusy = false,
            errorMessage = null,
            infoMessage = "Shift masih aktif. Lanjutkan transaksi atau tutup shift terlebih dahulu.",
          )
        }
        withContext(Dispatchers.Main) { onOpened() }
        return@launch
      }
      _state.update { it.copy(isBusy = true, errorMessage = null) }
      runCatching { gateEnginePort.openShift(openingCashMinor, null) }
        .onSuccess { shift ->
          _state.update {
            it.copy(
              isBusy = false,
              activeShift = shift,
              infoMessage = "Shift dibuka dengan modal awal ${shift.openingCashFormatted}.",
            )
          }
          withContext(Dispatchers.Main) { onOpened() }
        }
        .onFailure { err ->
          val existingShift = runCatching { gateEnginePort.activeShiftStatus() }.getOrNull()
          if (existingShift != null) {
            _state.update {
              it.copy(
                isBusy = false,
                activeShift = existingShift,
                errorMessage = null,
                infoMessage =
                  err.message?.takeIf { msg -> msg.isNotBlank() }
                    ?: "Shift masih aktif. Lanjutkan transaksi atau tutup shift terlebih dahulu.",
              )
            }
            withContext(Dispatchers.Main) { onOpened() }
          } else {
            _state.update {
              it.copy(
                isBusy = false,
                errorMessage = err.message ?: "Gagal membuka shift.",
              )
            }
          }
        }
    }
  }

  fun recoverVaultWithCode(
    recoveryCode: String,
    newPinBytes: ByteArray,
    onOutcome: (RecoveryOutcome) -> Unit,
  ) {
    scope.launch {
      _state.update { it.copy(isBusy = true, errorMessage = null) }
      try {
        val outcome = gateEnginePort.recoverVaultWithCode(recoveryCode.trim(), newPinBytes)
        val nextVault =
          if (outcome == RecoveryOutcome.RECOVERY_DRAIN_ONLY) {
            FfiVaultStatus.RECOVERY_DRAIN_ONLY
          } else {
            FfiVaultStatus.LOCKED
          }
        val drain =
          if (outcome == RecoveryOutcome.RECOVERY_DRAIN_ONLY) {
            runCatching { gateEnginePort.outboxDrainStatus() }.getOrDefault(FfiOutboxDrainStatus())
          } else {
            FfiOutboxDrainStatus()
          }
        _state.update {
          it.copy(
            isBusy = false,
            vaultStatus = nextVault,
            outboxDrain = drain,
            infoMessage =
              if (outcome == RecoveryOutcome.RESET_PIN_AND_CONTINUE) {
                "PIN baru tersimpan. Silakan buka kunci kembali."
              } else {
                "Mode penyelamatan data aktif. Kirim antrean transaksi yang tersisa."
              },
          )
        }
        withContext(Dispatchers.Main) { onOutcome(outcome) }
      } catch (err: Throwable) {
        _state.update {
          it.copy(isBusy = false, errorMessage = err.message ?: "Kode pemulihan tidak cocok.")
        }
      } finally {
        newPinBytes.fill(0)
      }
    }
  }

  fun triggerDrainSync() {
    scope.launch {
      _state.update { it.copy(isBusy = true, errorMessage = null) }
      runCatching {
        gateEnginePort.triggerSyncOnce()
        gateEnginePort.outboxDrainStatus()
      }.onSuccess { drain ->
        _state.update {
          it.copy(
            isBusy = false,
            outboxDrain = drain,
            infoMessage =
              if (drain.isOutboxDrained) "Seluruh antrean transaksi sudah terkirim."
              else "Pengiriman selesai sebagian. Coba lagi saat koneksi stabil.",
          )
        }
      }.onFailure { err ->
        _state.update {
          it.copy(isBusy = false, errorMessage = err.message ?: "Gagal mengirim antrean data.")
        }
      }
    }
  }

  fun lockSession(reason: FfiSessionLockReason = FfiSessionLockReason.IDLE_TIMEOUT) {
    scope.launch {
      runCatching { gateEnginePort.lockSession(reason) }
      _state.update {
        it.copy(
          vaultStatus = FfiVaultStatus.LOCKED,
          lockReason = reason,
          activeActorIdHex = null,
          activeShift = null,
        )
      }
    }
  }

  private fun startIdleMonitor() {
    idlePollJob?.cancel()
    idlePollJob =
      scope.launch {
        while (isActive) {
          delay(IDLE_POLL_INTERVAL_MS)
          if (_state.value.vaultStatus == FfiVaultStatus.UNLOCKED) {
            val locked = runCatching { gateEnginePort.checkIdleTimeout() }.getOrDefault(false)
            if (locked) {
              _state.update {
                it.copy(
                  vaultStatus = FfiVaultStatus.LOCKED,
                  lockReason = FfiSessionLockReason.IDLE_TIMEOUT,
                  activeActorIdHex = null,
                  activeShift = null,
                )
              }
            }
          }
        }
      }
  }

  fun dispose() {
    idlePollJob?.cancel()
    (onboardingPort as? AutoCloseable)?.close()
    (gateEnginePort as? AutoCloseable)?.close()
  }

  companion object {
    private const val IDLE_POLL_INTERVAL_MS: Long = 10_000L

    fun normalizeWhatsappE164(raw: String): String? {
      val compact = raw.trim().replace(" ", "").replace("-", "")
      val e164 =
        when {
          compact.startsWith("+") -> compact
          compact.startsWith("0") -> "+62${compact.drop(1)}"
          compact.startsWith("62") -> "+$compact"
          else -> return null
        }
      val digits = e164.drop(1)
      if (digits.length !in 8..15 || !digits.all { it in '0'..'9' }) return null
      return e164
    }
  }
}
