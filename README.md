# wpa3 Double_SSID_Tool (WPA2/WPA3)

## Double_SSID_Tool_WPA2_WPA3.py

**Script:** `Double_SSID_Tool_WPA2_WPA3.py`

This tool automates a "Double SSID" (or BSSID Confusion) attack. Instead of jamming frequencies, it creates **exact clones** of a target Access Point (AP), duplicating its **SSID** and **BSSID (MAC Address)**.

### How it works

1. **Layer 2 Confusion:** Clients within range see two physical sources emitting the exact same BSSID.
2. **Protocol Conflict:** The 802.11 protocol cannot efficiently handle duplicate BSSIDs on the same (or different) channels.
3. **Result:** Clients suffer from constant disconnections, failed handshakes, and complete connectivity loss.

### ✨ Key Features

*   **WPA2 & WPA3 (SAE) Mixed Mode:** Configured to support both legacy and modern clients simultaneously (`WPA-PSK SAE`) with optional PMF (`802.11w`).
*   **Manual Target Configuration (Cross-Band):**
    *   You can clone a 5 GHz AP but broadcast it on a 2.4 GHz channel.
    *   Devices often prefer the stronger signal of the rogue 2.4 GHz AP, leading to successful hijacking.
*   **Hidden Network Support:** Capable of cloning hidden SSIDs (configurable via `ignore_broadcast_ssid`).
*   **Multi-SSID Support:** Spawn multiple virtual interfaces to attack several networks at once.
*   **6 GHz Support (Wi-Fi 6E/7):** Uses a frequency-based scan workaround to reliably detect and clone 6 GHz networks.
*   **Channel Tracking:** Optional second adapter monitors the target AP and automatically follows channel changes.
*   **WPA Mode Selector:** Choose between WPA2-only (`WPA-PSK`, PMF off) or WPA2/WPA3-Mixed (`WPA-PSK SAE`, PMF optional) at runtime.
*   **Regulatory Domain Selection:** Country code (default `PA`) is applied via `iw reg set` before the scan so 5/6 GHz channels are unlocked.

### Prerequisites

*   Linux (Kali Linux recommended)
*   Python 3.7+
*   `hostapd` with WPA3-SAE support
*   `dnsmasq` (optional, for DHCP)
*   A wireless card that supports monitor mode and packet injection (e.g., Alfa AWUS036ACH)
*   For 6 GHz support: a Wi-Fi 6E/7 capable adapter

### ⚙️ Installation

```bash
git clone https://github.com/Nuseo1/wpa3-Double_SSID_Tool.git
cd wpa3-Double_SSID_Tool
chmod +x Double_SSID_Tool_WPA2_WPA3.py
```

### Usage

```bash
sudo python3 Double_SSID_Tool_WPA2_WPA3.py
```

*Follow the interactive prompts to:*

1. Select the WPA mode (WPA2-only or WPA2/WPA3-Mixed).
2. Enter the regulatory country code (default `PA`).
3. Choose whether to enable channel tracking and/or include the 6 GHz band.
4. Select the scanner adapter (monitor mode) and pick targets from the scan.
5. Assign an attack adapter per target — if channel tracking is disabled, the scanner adapter itself can be reused.

### ⚠️ Important Note

This tool is intended **only** for educational and research purposes, and for security assessments on networks you own or have explicit permission to test. Unauthorized use against networks you do not own is illegal.

### Background

A Rogue AP implementation that creates protocol confusion at Layer 2 by cloning legitimate networks.

---

## Repository Structure

```
wpa3-Double_SSID_Tool/
├── Double_SSID_Tool_WPA2_WPA3.py   
└── README.md
```
