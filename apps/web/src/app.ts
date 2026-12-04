/**
 * Thin Zero-Logic UI Controller for Web Class B (`SAD §1.9`, `§6.2`; `ADR-0141`).
 *
 * Uses `bigint` minor units exclusively (zero floats) and delegates cryptographic/CBOR
 * invariants to `atago-wasm` + server-side KMS (`POST /v1/b/vt/events`).
 */

import { LaneBWebClient } from "./lane_b_client.js";
import {
  assertOnlineFailClosed,
  assertSecureTransport,
  assertZeroBrowserSecrets,
} from "./security_guard.js";

const QTY_SCALE = 10_000n;

interface UiCartLine {
  readonly sku: string;
  readonly itemName: string;
  readonly unitPriceMinor: bigint;
  readonly qtyScaled: bigint;
  readonly subtotalMinor: bigint;
}

function formatRupiahMinor(minor: bigint): string {
  const digits = minor.toString();
  const grouped = digits.replace(/\B(?=(\d{3})+(?!\d))/g, ".");
  return `Rp ${grouped}`;
}

function parseStrictPositiveBigInt(raw: string): bigint | null {
  const trimmed = raw.trim();
  if (!/^[1-9][0-9]*$/.test(trimmed)) {
    return null;
  }
  return BigInt(trimmed);
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function bootstrapWebClassB(): void {
  assertZeroBrowserSecrets(window);
  assertSecureTransport(window.location);

  const client = new LaneBWebClient(window.location.origin);
  const cart: UiCartLine[] = [];
  let vtPolicyEnabled = false;

  const networkBadge = document.getElementById("network-badge");
  const policyBadge = document.getElementById("policy-badge");
  const banner = document.getElementById("fail-closed-banner");
  const commitBtn = document.getElementById("btn-commit-sale") as HTMLButtonElement | null;

  function syncFailClosedUi(): void {
    const online = navigator.onLine;
    if (networkBadge) {
      networkBadge.textContent = online
        ? "ONLINE — TLS AKTIF"
        : "OFFLINE — TRANSAKSI DITAHAN";
      networkBadge.className = online ? "badge badge-online" : "badge badge-offline";
    }
    const ready = online && vtPolicyEnabled && cart.length > 0;
    if (commitBtn) {
      commitBtn.disabled = !ready;
    }
    if (banner) {
      if (online && vtPolicyEnabled) {
        banner.classList.add("hidden");
      } else {
        banner.classList.remove("hidden");
      }
    }
  }

  window.addEventListener("online", syncFailClosedUi);
  window.addEventListener("offline", () => {
    syncFailClosedUi();
  });

  const addLineBtn = document.getElementById("btn-add-line");
  addLineBtn?.addEventListener("click", () => {
    const skuInput = document.getElementById("vt-sku") as HTMLInputElement | null;
    const nameInput = document.getElementById("vt-name") as HTMLInputElement | null;
    const priceInput = document.getElementById("vt-price") as HTMLInputElement | null;
    const qtyInput = document.getElementById("vt-qty") as HTMLInputElement | null;

    const sku = (skuInput?.value ?? "").trim();
    const itemName = (nameInput?.value ?? "").trim();
    const unitPriceMinor = parseStrictPositiveBigInt(priceInput?.value ?? "");
    const qtyScaled = parseStrictPositiveBigInt(qtyInput?.value ?? "");

    if (!sku || !itemName || unitPriceMinor === null || qtyScaled === null) {
      return;
    }
    const product = qtyScaled * unitPriceMinor;
    if (product % QTY_SCALE !== 0n) {
      return;
    }
    const subtotalMinor = product / QTY_SCALE;
    if (subtotalMinor <= 0n) {
      return;
    }

    cart.push({ sku, itemName, unitPriceMinor, qtyScaled, subtotalMinor });
    renderCart();
    syncFailClosedUi();
  });

  function renderCart(): void {
    const tbody = document.getElementById("cart-rows");
    const totalEl = document.getElementById("cart-total");
    if (!tbody || !totalEl) {
      return;
    }
    tbody.replaceChildren();
    let totalMinor = 0n;
    for (const line of cart) {
      totalMinor += line.subtotalMinor;
      const tr = document.createElement("tr");
      const tdName = document.createElement("td");
      tdName.textContent = `${line.sku} — ${line.itemName}`;
      const tdQty = document.createElement("td");
      tdQty.textContent = line.qtyScaled.toString();
      const tdSub = document.createElement("td");
      tdSub.textContent = formatRupiahMinor(line.subtotalMinor);
      tr.append(tdName, tdQty, tdSub);
      tbody.appendChild(tr);
    }
    totalEl.textContent = formatRupiahMinor(totalMinor);
  }

  const enableVtBtn = document.getElementById("btn-enable-vt");
  enableVtBtn?.addEventListener("click", async () => {
    try {
      assertOnlineFailClosed(navigator);
      const reply = await client.setTenantVtPolicy(true);
      vtPolicyEnabled =
        reply.vaultTierPolicy === "STANDARD" && reply.webVirtualTerminalEnabled;
      if (policyBadge) {
        policyBadge.textContent = vtPolicyEnabled
          ? "VT: AKTIF (STANDARD)"
          : `VT: DITOLAK (${reply.vaultTierPolicy})`;
        policyBadge.className = vtPolicyEnabled ? "badge badge-online" : "badge badge-locked";
      }
    } catch {
      vtPolicyEnabled = false;
      if (policyBadge) {
        policyBadge.textContent = "VT: TERKUNCI FAIL-CLOSED";
        policyBadge.className = "badge badge-locked";
      }
    } finally {
      syncFailClosedUi();
    }
  });

  const disableVtBtn = document.getElementById("btn-disable-vt");
  disableVtBtn?.addEventListener("click", async () => {
    try {
      assertOnlineFailClosed(navigator);
      await client.setTenantVtPolicy(false);
    } finally {
      vtPolicyEnabled = false;
      if (policyBadge) {
        policyBadge.textContent = "VT: NONAKTIF (KILL-SWITCH)";
        policyBadge.className = "badge badge-locked";
      }
      syncFailClosedUi();
    }
  });

  const tabVt = document.getElementById("tab-vt");
  const tabOwner = document.getElementById("tab-owner");
  const panelVt = document.getElementById("panel-vt");
  const panelOwner = document.getElementById("panel-owner");

  tabVt?.addEventListener("click", () => {
    tabVt.classList.add("active");
    tabOwner?.classList.remove("active");
    panelVt?.classList.remove("hidden");
    panelOwner?.classList.add("hidden");
  });

  tabOwner?.addEventListener("click", () => {
    tabOwner.classList.add("active");
    tabVt?.classList.remove("active");
    panelOwner?.classList.remove("hidden");
    panelVt?.classList.add("hidden");
  });

  // Reference helper so audit receipt renderer remains typed and ready for FIDO2 commit flow.
  void bytesToHex;
  syncFailClosedUi();
}

if (typeof window !== "undefined") {
  window.addEventListener("DOMContentLoaded", bootstrapWebClassB);
}
