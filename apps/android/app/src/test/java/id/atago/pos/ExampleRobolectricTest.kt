package id.atago.pos

import android.content.Context
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import id.atago.pos.ffi.FfiProtectionLevel
import id.atago.pos.ffi.FfiVaultStatus
import id.atago.pos.ffi.LocalContractEngine
import id.atago.pos.hal.AndroidThermalPrinterHal
import id.atago.pos.hal.DefaultBarcodeScannerHal
import id.atago.pos.security.HardwareKeystorePort
import id.atago.pos.security.HardwareKeystoreStatus
import id.atago.pos.ui.PosViewModel
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLooper
import javax.crypto.Cipher

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w412dp-h915dp")
class ExampleRobolectricTest {

  @get:Rule
  val composeTestRule = createComposeRule()

  private class FakeHardwareKeystore(
    private val hardwareBacked: Boolean = true,
  ) : HardwareKeystorePort {
    override fun inspectOrProvisionDeviceKey(requireBiometricAuth: Boolean): HardwareKeystoreStatus {
      return if (hardwareBacked) {
        HardwareKeystoreStatus(
          protectionLevel = FfiProtectionLevel.HARDWARE,
          hardwareBacked = true,
          isStrongBoxBacked = true,
          label = "StrongBox Hardware",
          diagnostic = "Simulasi StrongBox untuk Robolectric",
        )
      } else {
        HardwareKeystoreStatus(
          protectionLevel = FfiProtectionLevel.UNAVAILABLE,
          hardwareBacked = false,
          isStrongBoxBacked = false,
          label = "Perangkat Lunak (Ditolak)",
          diagnostic = "Tidak ada StrongBox atau TEE",
        )
      }
    }

    override fun createUnwrapCipher(): Cipher? = null
  }

  @Test
  fun `read app name string from context`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val appName = context.getString(R.string.app_name)
    assertEquals("AtaGO Kasir", appName)
  }

  @Test
  fun `software only device fails closed on lock screen`() {
    val engine = LocalContractEngine(initialHardwareLevel = FfiProtectionLevel.UNAVAILABLE)
    val viewModel =
      PosViewModel(
        engine = engine,
        keystorePort = FakeHardwareKeystore(hardwareBacked = false),
        printerHal = AndroidThermalPrinterHal(),
        scannerHal = DefaultBarcodeScannerHal(),
        ioDispatcher = Dispatchers.Unconfined,
      )

    composeTestRule.setContent {
      val uiState by viewModel.uiState.collectAsState()
      AtaGoRootApp(uiState = uiState, viewModel = viewModel, biometricGate = null)
    }

    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("hardware_fail_closed_banner").assertIsDisplayed()
    assertTrue(MainActivity.shouldEnableFlagSecure(viewModel.uiState.value))
  }

  @Test
  fun `cashier cuj provision unlock checkout and idempotent reprint`() {
    val payloads = mutableListOf<ByteArray>()
    val engine = LocalContractEngine()
    val printerHal = AndroidThermalPrinterHal(transport = { payloads.add(it) })
    val viewModel =
      PosViewModel(
        engine = engine,
        keystorePort = FakeHardwareKeystore(hardwareBacked = true),
        printerHal = printerHal,
        scannerHal = DefaultBarcodeScannerHal(),
        ioDispatcher = Dispatchers.Unconfined,
      )

    composeTestRule.setContent {
      val uiState by viewModel.uiState.collectAsState()
      AtaGoRootApp(uiState = uiState, viewModel = viewModel, biometricGate = null)
    }

    ShadowLooper.idleMainLooper()
    composeTestRule.waitForIdle()

    for (digit in listOf('1', '2', '3', '4', '5', '6')) {
      composeTestRule.onNodeWithTag("vault_pin_digit_$digit").performScrollTo().performClick()
    }
    composeTestRule.onNodeWithTag("pin_submit_button").performScrollTo().performClick()
    ShadowLooper.idleMainLooper()
    composeTestRule.waitUntil(timeoutMillis = 3_000L) {
      viewModel.uiState.value.engineState.vaultStatus == FfiVaultStatus.LOCKED
    }
    composeTestRule.waitForIdle()
    assertEquals(FfiVaultStatus.LOCKED, viewModel.uiState.value.engineState.vaultStatus)

    for (digit in listOf('1', '2', '3', '4', '5', '6')) {
      composeTestRule.onNodeWithTag("vault_pin_digit_$digit").performScrollTo().performClick()
    }
    composeTestRule.onNodeWithTag("pin_submit_button").performScrollTo().performClick()
    ShadowLooper.idleMainLooper()
    composeTestRule.waitUntil(timeoutMillis = 3_000L) {
      viewModel.uiState.value.engineState.vaultStatus == FfiVaultStatus.UNLOCKED
    }
    composeTestRule.waitForIdle()
    assertEquals(FfiVaultStatus.UNLOCKED, viewModel.uiState.value.engineState.vaultStatus)
    assertFalse(MainActivity.shouldEnableFlagSecure(viewModel.uiState.value))

    composeTestRule.onNodeWithTag("catalog_item_item-minyak-1l").performClick()
    ShadowLooper.idleMainLooper()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("cart_total_text").assertIsDisplayed()
    composeTestRule.onNodeWithTag("cart_total_text").assertTextEquals("Rp 17.500")

    composeTestRule.onNodeWithTag("cart_checkout_button").performClick()
    composeTestRule.waitForIdle()
    composeTestRule.onNodeWithTag("checkout_confirm_button").performClick()
    ShadowLooper.idleMainLooper()
    composeTestRule.waitUntil(timeoutMillis = 3_000L) {
      viewModel.uiState.value.receiptDialogOpen
    }
    composeTestRule.waitForIdle()

    composeTestRule.onNodeWithTag("receipt_verbatim_text").performScrollTo().assertIsDisplayed()
    composeTestRule.onNodeWithTag("receipt_print_button").performScrollTo().performClick()
    ShadowLooper.idleMainLooper()
    composeTestRule.mainClock.advanceTimeBy(500L)
    assertEquals(1, payloads.size)

    composeTestRule.onNodeWithTag("receipt_reprint_button").performScrollTo().performClick()
    ShadowLooper.idleMainLooper()
    composeTestRule.mainClock.advanceTimeBy(500L)
    assertEquals(2, payloads.size)
    assertTrue(payloads[0].contentEquals(payloads[1]))
    assertEquals(1L, viewModel.uiState.value.engineState.outbox.pendingCount)

    composeTestRule.onNodeWithTag("receipt_void_button").performScrollTo().performClick()
    ShadowLooper.idleMainLooper()
    composeTestRule.mainClock.advanceTimeBy(500L)
    assertTrue(MainActivity.shouldEnableFlagSecure(viewModel.uiState.value))
  }
}
