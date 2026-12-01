#include <Arduino.h>
#include <Wire.h>
#include <SPI.h>
#include <WiFi.h>
#include <NetworkClient.h>
#include <WebServer.h>
#include <ESPmDNS.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <Adafruit_PN532.h>

// --- WiFi & Web Server Configuration ---
const char* WIFI_SSID = "secretSSID";
const char* WIFI_PASS = "secretPASS";
WebServer server(80);
bool wifiConnected = false;

// --- OLED Configuration ---
#define SCREEN_WIDTH 128
#define SCREEN_HEIGHT 64
#define OLED_RESET    -1
#define OLED_ADDRESS  0x3C

#define I2C_SDA 21
#define I2C_SCL 22

Adafruit_SSD1306 display(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, OLED_RESET);

// Default ESP32 VSPI pins: SCK=18, MISO=19, MOSI=23
#define PN532_SS 5
Adafruit_PN532 nfc(PN532_SS, &SPI);

uint32_t scanCount = 0;

enum WriteMode { MODE_READ, MODE_WRITE_TEXT, MODE_WRITE_URL, MODE_FORMAT, MODE_WIPE, MODE_COPY_READ, MODE_COPY_WRITE };
WriteMode currentMode = MODE_READ;
String pendingData = "";

// --- Copy Buffer State ---
enum CopyCardType   { COPY_NONE, COPY_MIFARE, COPY_NTAG };
enum MifareKeyStyle { MIFARE_KEY_FACTORY, MIFARE_KEY_MAD, MIFARE_KEY_NDEF };

CopyCardType copyCardType = COPY_NONE;
uint8_t  copySourceUid[7] = { 0 };
uint8_t  copySourceUidLen = 0;
uint8_t  copyBuf[1024]    = { 0 }; // 16 sectors * 64B (MIFARE 1K) or up to 222 pages * 4B (NTAG216)
bool     copySectorValid[16]   = { false };
uint8_t  copySectorKeyType[16] = { 0 };
uint8_t  copyNtagCC[4]    = { 0 };
uint16_t copyNtagPages    = 0;

// --- Web UI State & Non-Blocking Card Cooldown ---
unsigned long lastCardTime = 0;
const unsigned long CARD_COOLDOWN_MS = 1500;

String lastStatus   = "Ready. Tap a card or pick a mode.";
String lastCardUid  = "-";
String lastCardType = "-";
String lastCardData = "-";

const int MAX_LOG_LINES = 15;
String webLogLines[MAX_LOG_LINES];
int webLogCount = 0;

void addWebLog(const String& msg) {
  unsigned long sec = millis() / 1000;
  char ts[12];
  snprintf(ts, sizeof(ts), "[%02lu:%02lu] ", (sec / 60) % 100, sec % 60);
  String entry = String(ts) + msg;

  if (webLogCount < MAX_LOG_LINES) {
    webLogLines[webLogCount++] = entry;
  } else {
    for (int i = 1; i < MAX_LOG_LINES; i++) {
      webLogLines[i - 1] = webLogLines[i];
    }
    webLogLines[MAX_LOG_LINES - 1] = entry;
  }
}

const char* getModeName() {
  switch (currentMode) {
    case MODE_READ:       return "READ";
    case MODE_WRITE_TEXT: return "WRITE TEXT";
    case MODE_WRITE_URL:  return "WRITE URL";
    case MODE_FORMAT:     return "FORMAT";
    case MODE_WIPE:       return "WIPE";
    case MODE_COPY_READ:  return "COPY (1/2: TAP SOURCE)";
    case MODE_COPY_WRITE: return "COPY (2/2: TAP TARGET)";
    default:              return "UNKNOWN";
  }
}

String jsonEscape(const String& s) {
  String out = "";
  out.reserve(s.length() + 8);
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"')       out += "\\\"";
    else if (c == '\\') out += "\\\\";
    else if (c == '\n') out += "\\n";
    else if (c == '\r') { /* skip */ }
    else if ((uint8_t)c >= 32) out += c;
  }
  return out;
}

// Helper function to compress URI prefix codes into single bytes for saving storage
const char* getUriPrefix(uint8_t code) {
  switch (code) {
    case 0x01: return "http://www.";
    case 0x02: return "https://www.";
    case 0x03: return "http://";
    case 0x04: return "https://";
    case 0x05: return "tel:";
    case 0x06: return "mailto:";
    default:   return "";
  }
}

String bytesToHex(const uint8_t* buf, size_t len, bool spaces = true) {
  String out = "";
  for (size_t i = 0; i < len; i++) {
    if (buf[i] < 0x10) out += "0";
    out += String(buf[i], HEX);
    if (spaces && i < len - 1) out += " ";
  }
  out.toUpperCase();
  return out;
}

String extractPrintableText(const uint8_t* buf, size_t len) {
  String out = "";
  for (size_t i = 0; i < len; i++) {
    if (buf[i] >= 32 && buf[i] <= 126) {
      out += (char)buf[i];
    } else if (out.length() > 0 && out[out.length() - 1] != ' ') {
      out += ' ';
    }
  }
  out.trim();
  return out;
}

void renderOLED(const String& header, const String& line1, const String& line2, const String& body) {
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);

  display.setCursor(0, 0);
  display.println(header);
  display.drawFastHLine(0, 10, 128, SSD1306_WHITE);

  display.setCursor(0, 16);
  display.println(line1);

  display.setCursor(0, 26);
  display.println(line2);

  display.setCursor(0, 38);
  if (body.length() > 63) {
    display.println(body.substring(0, 60) + "...");
  } else {
    display.println(body);
  }
  display.display();
}

void showReadyScreen() {
  String line2 = wifiConnected ? ("IP: " + WiFi.localIP().toString()) : "Tap a card...";
  renderOLED("Manny's PN532", "Mode: READ", line2, "TEXT/URL/FMT/WIPE/CPY");
}

// Re-selects a halted MIFARE Classic card before trying another key
bool reselectCard() {
  uint8_t dummyUid[7];
  uint8_t dummyLen;
  return nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, dummyUid, &dummyLen, 200);
}

// Authenticates a MIFARE Classic block, waking the card if the first key fails
// - Starts with the NDEF public key (0xD3F7D3F7D3F7), then tries the default key (0xFFFFFFFFFFFF)
// 
bool authMifareBlock(uint8_t* uid, uint8_t uidLength, uint8_t block) {
  uint8_t ndefKey[6]    = { 0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7 };
  uint8_t defaultKey[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

  if (nfc.mifareclassic_AuthenticateBlock(uid, uidLength, block, 0, ndefKey)) {
    return true;
  }
  if (!reselectCard()) return false;
  return nfc.mifareclassic_AuthenticateBlock(uid, uidLength, block, 0, defaultKey);
}

// --- Lock Diagnostics (MIFARE Classic) ---
void diagnoseMifareSectorLock(uint8_t* uid, uint8_t uidLength, uint8_t sector) {
  uint8_t defaultKey[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
  uint8_t ndefKey[6]    = { 0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7 };
  uint8_t madKey[6]     = { 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5 };

  uint8_t trailerBlock = (sector * 4) + 3;
  uint8_t trailer[16]  = { 0 };
  const char* authedWith = nullptr;

  struct KeyAttempt { const char* label; uint8_t keyNum; uint8_t* key; };
  KeyAttempt attempts[4] = {
    { "Factory Key A", 0, defaultKey },
    { "Factory Key B", 1, defaultKey },
    { "NDEF Key A",    0, ndefKey    },
    { "MAD Key A",     0, madKey     }
  };

  for (int i = 0; i < 4; i++) {
    if (!reselectCard()) {
      Serial.print("  [Debug] Sector "); Serial.print(sector); Serial.println(": Card removed during diagnosis.");
      return;
    }
    if (nfc.mifareclassic_AuthenticateBlock(uid, uidLength, trailerBlock, attempts[i].keyNum, attempts[i].key)) {
      if (nfc.mifareclassic_ReadDataBlock(trailerBlock, trailer)) {
        authedWith = attempts[i].label;
        break;
      }
    }
  }

  if (!authedWith) {
    Serial.print("  [Debug] Sector "); Serial.print(sector);
    Serial.println(": Auth failed with all standard keys (Factory A/B, NDEF A, MAD A) -> Custom key lock (or bricked sector).");
    return;
  }

  uint8_t b6 = trailer[6], b7 = trailer[7], b8 = trailer[8];
  uint8_t c1 = (b7 >> 4) & 0x0F;
  uint8_t c2 =  b8       & 0x0F;
  uint8_t c3 = (b8 >> 4) & 0x0F;

  uint8_t c1_inv = (~b6)      & 0x0F;
  uint8_t c2_inv = ((~b6) >> 4) & 0x0F;
  uint8_t c3_inv = (~b7)      & 0x0F;

  Serial.print("  [Debug] Sector "); Serial.print(sector);
  Serial.print(" (authed via "); Serial.print(authedWith);
  Serial.print(", Access="); Serial.print(bytesToHex(trailer + 6, 4, true));
  Serial.print("): ");

  if (c1 != c1_inv || c2 != c2_inv || c3 != c3_inv) {
    Serial.println("CORRUPTED access bits -> PERMANENTLY LOCKED (bricked).");
    return;
  }

  uint8_t tBits = (((c1 >> 3) & 1) << 2) | (((c2 >> 3) & 1) << 1) | ((c3 >> 3) & 1);
  switch (tBits) {
    case 0b001: Serial.println("Trailer writable by Key A only (Factory config)."); break;
    case 0b011: Serial.println("Trailer writable by Key B only -> Likely uses a CUSTOM Key B."); break;
    case 0b010:
    case 0b110:
    case 0b111: Serial.println("Trailer access bits set to NEVER WRITE -> PERMANENTLY LOCKED."); break;
    case 0b100: Serial.println("Keys writable by Key B only; access bits PERMANENTLY LOCKED."); break;
    case 0b101: Serial.println("Access bits writable by Key B only; keys PERMANENTLY LOCKED."); break;
    case 0b000: Serial.println("Keys writable by Key A only; access bits PERMANENTLY LOCKED."); break;
  }
}

// --- Lock Diagnostics (Ultralight / NTAG) ---
void diagnoseNTAGLock(uint8_t failedPage) {
  Serial.print("  [Debug] Diagnosing NTAG/UL lock after failure at page "); Serial.println(failedPage);
  if (!reselectCard()) {
    Serial.println("  [Debug] Card removed before lock diagnosis could run.");
    return;
  }

  // 1. Static Lock Bytes (Page 2, bytes 2-3)
  uint8_t p2[4] = { 0 };
  if (nfc.ntag2xx_ReadPage(2, p2)) {
    Serial.print("  [Debug] Static Lock Bytes (Page 2[2..3]): ");
    Serial.print(bytesToHex(p2 + 2, 2, true));
    if (p2[2] != 0x00 || p2[3] != 0x00) {
      Serial.print(" -> PERMANENT OTP lock active (");
      if (p2[2] & 0x08) Serial.print("Page3/CC ");
      if (p2[2] & 0xF0) Serial.print("Pages4-7 ");
      if (p2[3] != 0x00) Serial.print("Pages8-15 ");
      if (p2[2] & 0x07) Serial.print("BlockLockBits");
      Serial.println(")");
    } else {
      Serial.println(" (unlocked)");
    }
  } else {
    Serial.println("  [Debug] Could not read Page 2 (Static Lock Bytes).");
    reselectCard();
  }

  // 2. Capability Container (Page 3)
  uint8_t cc[4] = { 0 };
  if (nfc.ntag2xx_ReadPage(3, cc)) {
    Serial.print("  [Debug] Page 3 CC: "); Serial.print(bytesToHex(cc, 4, true));
    if (cc[0] == 0xE1 && cc[3] == 0x0F) {
      Serial.println(" -> NDEF Read-Only flag set (CC[3]=0x0F)");
    } else if (cc[0] == 0xE1 && cc[3] != 0x00) {
      Serial.println(" -> Restricted NDEF write access (CC[3]!=0x00)");
    } else {
      Serial.println("");
    }
  } else {
    Serial.println("  [Debug] Could not read Page 3 (CC).");
    reselectCard();
    return;
  }

  // 3. NTAG21x Dynamic Lock Bytes & Password Config (CFG0 / CFG1)
  uint8_t dynLockPage = 0, cfg0Page = 0, cfg1Page = 0;
  if (cc[0] == 0xE1 && cc[2] == 0x12)      { dynLockPage = 40;  cfg0Page = 41;  cfg1Page = 42;  } // NTAG213
  else if (cc[0] == 0xE1 && cc[2] == 0x3E) { dynLockPage = 130; cfg0Page = 131; cfg1Page = 132; } // NTAG215
  else if (cc[0] == 0xE1 && cc[2] == 0x6D) { dynLockPage = 226; cfg0Page = 227; cfg1Page = 228; } // NTAG216

  if (dynLockPage == 0) {
    Serial.println("  [Debug] Classic Ultralight or unknown CC size; no NTAG21x dynamic/password config pages.");
    return;
  }

  uint8_t dynLock[4] = { 0 };
  if (nfc.ntag2xx_ReadPage(dynLockPage, dynLock)) {
    Serial.print("  [Debug] Dynamic Lock Bytes (Page "); Serial.print(dynLockPage); Serial.print("): ");
    Serial.print(bytesToHex(dynLock, 3, true));
    if ((dynLock[0] | dynLock[1] | dynLock[2]) != 0) {
      Serial.println(" -> PERMANENT OTP lock active on upper user pages!");
    } else {
      Serial.println(" (unlocked)");
    }
  } else {
    Serial.print("  [Debug] Could not read Dynamic Lock Page "); Serial.println(dynLockPage);
    reselectCard();
  }

  uint8_t cfg0[4] = { 0 };
  if (nfc.ntag2xx_ReadPage(cfg0Page, cfg0)) {
    uint8_t auth0 = cfg0[3];
    if (auth0 < 0xFF) {
      Serial.print("  [Debug] PASSWORD PROTECTION ACTIVE: AUTH0 = Page "); Serial.print(auth0);
      Serial.println(" (pages >= AUTH0 require 4-byte PWD_AUTH).");
      uint8_t cfg1[4] = { 0 };
      if (nfc.ntag2xx_ReadPage(cfg1Page, cfg1)) {
        uint8_t access = cfg1[0];
        Serial.print("  [Debug] CFG1 ACCESS=0x"); Serial.print(access, HEX);
        Serial.print(" (PROT="); Serial.print((access & 0x80) ? "Read+Write" : "Write-Only");
        Serial.print(", CFGLCK="); Serial.print((access & 0x40) ? "LOCKED" : "unlocked");
        Serial.print(", AUTHLIM="); Serial.print(access & 0x07);
        Serial.println(")");
      }
    } else {
      Serial.println("  [Debug] Password Protection: Disabled (AUTH0=0xFF)");
    }
  } else {
    Serial.print("  [Debug] Could not read CFG0 (Page "); Serial.print(cfg0Page);
    Serial.println(") -> May be read-protected by password or non-NTAG21x chip.");
    reselectCard();
  }
}

// --- Shared Command Processor (used by both Serial Monitor & Web Server) ---
bool processCommand(const String& rawCmd, String& outMsg) {
  String cmd = rawCmd;
  cmd.trim();
  if (cmd.length() == 0) {
    outMsg = "Empty command.";
    return false;
  }

  if (cmd.equalsIgnoreCase("CANCEL") || cmd.equalsIgnoreCase("READ")) {
    currentMode = MODE_READ;
    pendingData = "";
    copyCardType = COPY_NONE;
    copySourceUidLen = 0;
    outMsg = "Cancelled. Back to READ mode.";
    lastStatus = outMsg;
    addWebLog("[Mode] " + outMsg);
    Serial.println("[Mode] " + outMsg);
    showReadyScreen();
    return true;
  }

  if (cmd.startsWith("TEXT:") || cmd.startsWith("text:")) {
    String val = cmd.substring(5);
    val.trim();
    if (val.length() == 0 || val.length() > 110) {
      outMsg = "Text must be 1-110 characters.";
      Serial.println("[Error] " + outMsg);
      return false;
    }
    pendingData = val;
    currentMode = MODE_WRITE_TEXT;
    outMsg = "WRITE TEXT queued: " + pendingData + " — Tap a card!";
    lastStatus = outMsg;
    addWebLog("[Mode] WRITE TEXT: " + pendingData);
    Serial.print("[Mode] WRITE TEXT queued: "); Serial.println(pendingData);
    Serial.println("Tap a card to write (or type CANCEL)...");
    renderOLED("WRITE MODE: TEXT", "Tap card now!", "Payload:", pendingData);
    return true;
  }
  else if (cmd.startsWith("URL:") || cmd.startsWith("url:")) {
    String val = cmd.substring(4);
    val.trim();
    if (val.length() == 0 || val.length() > 110) {
      outMsg = "URL must be 1-110 characters.";
      Serial.println("[Error] " + outMsg);
      return false;
    }
    pendingData = val;
    currentMode = MODE_WRITE_URL;
    outMsg = "WRITE URL queued: " + pendingData + " — Tap a card!";
    lastStatus = outMsg;
    addWebLog("[Mode] WRITE URL: " + pendingData);
    Serial.print("[Mode] WRITE URL queued: "); Serial.println(pendingData);
    Serial.println("Tap a card to write (or type CANCEL)...");
    renderOLED("WRITE MODE: URL", "Tap card now!", "Payload:", pendingData);
    return true;
  }
  else if (cmd.equalsIgnoreCase("FORMAT")) {
    currentMode = MODE_FORMAT;
    pendingData = "";
    outMsg = "FORMAT queued — Tap MIFARE Classic, Ultralight, or NTAG card!";
    lastStatus = outMsg;
    addWebLog("[Mode] FORMAT queued");
    Serial.println("[Mode] FORMAT NDEF queued.");
    Serial.println("Tap a MIFARE Classic, Ultralight, or NTAG card (or type CANCEL)...");
    renderOLED("FORMAT MODE", "Tap card to format", "MIFARE / NTAG / UL", "Type CANCEL to abort");
    return true;
  }
  else if (cmd.equalsIgnoreCase("WIPE")) {
    currentMode = MODE_WIPE;
    pendingData = "";
    outMsg = "WIPE queued — Tap MIFARE Classic (factory) or NTAG (blank)!";
    lastStatus = outMsg;
    addWebLog("[Mode] WIPE queued");
    Serial.println("[Mode] WIPE queued.");
    Serial.println("Tap a MIFARE Classic (factory reset) or NTAG (blank data) card (or type CANCEL)...");
    renderOLED("WIPE MODE", "Tap card to wipe!", "MIFARE: Factory", "NTAG: Blank data");
    return true;
  }
  else if (cmd.equalsIgnoreCase("COPY")) {
    currentMode = MODE_COPY_READ;
    pendingData = "";
    copyCardType = COPY_NONE;
    copySourceUidLen = 0;
    outMsg = "COPY (1/2) queued — Tap SOURCE card to read!";
    lastStatus = outMsg;
    addWebLog("[Mode] COPY (1/2) queued");
    Serial.println("[Mode] COPY queued (Step 1/2).");
    Serial.println("Tap SOURCE MIFARE Classic or NTAG card to read (or type CANCEL)...");
    renderOLED("COPY MODE (1/2)", "Tap SOURCE card!", "MIFARE or NTAG", "Type CANCEL to abort");
    return true;
  }
  else {
    outMsg = "Unknown command. Use: TEXT:<msg> | URL:<link> | FORMAT | WIPE | COPY | CANCEL";
    Serial.println("[Help] Commands: TEXT:<msg> | URL:<link> | FORMAT | WIPE | COPY | CANCEL");
    return false;
  }
}

// --- Serial Command Handler ---
void checkSerialCommands() {
  if (!Serial.available()) return;

  String cmd = Serial.readStringUntil('\n');
  String msg;
  processCommand(cmd, msg);
}

// --- NTAG NDEF Writer ---
bool writeNdefNTAG(bool isUrl, const String& data) {
  uint8_t buf[136] = { 0 };
  size_t idx = 0;

  uint8_t recordType = isUrl ? 'U' : 'T';
  uint8_t prefixCode = 0x00;
  String body = data;

  if (isUrl) {
    if (body.startsWith("http://www."))       { prefixCode = 0x01; body = body.substring(11); }
    else if (body.startsWith("https://www.")) { prefixCode = 0x02; body = body.substring(12); }
    else if (body.startsWith("http://"))      { prefixCode = 0x03; body = body.substring(7); }
    else if (body.startsWith("https://"))     { prefixCode = 0x04; body = body.substring(8); }
    else if (body.startsWith("tel:"))         { prefixCode = 0x05; body = body.substring(4); }
    else if (body.startsWith("mailto:"))      { prefixCode = 0x06; body = body.substring(7); }
  }

  uint8_t payloadLen = isUrl ? (1 + body.length()) : (3 + body.length());
  uint8_t ndefLen = 4 + payloadLen;

  if (ndefLen + 3 > sizeof(buf)) {
    Serial.println("[Error] Payload too large for NTAG buffer.");
    return false;
  }

  buf[idx++] = 0x03;       // NDEF Message TLV Tag
  buf[idx++] = ndefLen;    // TLV Length
  buf[idx++] = 0xD1;       // Short Well-Known Record
  buf[idx++] = 0x01;       // Type Length
  buf[idx++] = payloadLen; // Payload Length
  buf[idx++] = recordType; // 'U' or 'T'

  if (isUrl) {
    buf[idx++] = prefixCode;
  } else {
    buf[idx++] = 0x02;
    buf[idx++] = 'e';
    buf[idx++] = 'n';
  }

  for (size_t i = 0; i < body.length(); i++) {
    buf[idx++] = (uint8_t)body[i];
  }
  buf[idx++] = 0xFE;       // Terminator TLV

  uint8_t totalPages = (idx + 3) / 4;

  // Check Page 3 CC capacity so we don't silently overflow smaller cards (e.g. 48-byte Ultralight = 12 pages)
  uint8_t cc[4] = { 0 };
  if (nfc.ntag2xx_ReadPage(3, cc) && cc[0] == 0xE1 && cc[2] > 0) {
    uint16_t maxPages = (uint16_t)cc[2] * 2;
    if (totalPages > maxPages) {
      Serial.print("[Error] Payload needs "); Serial.print(totalPages);
      Serial.print(" pages ("); Serial.print(idx);
      Serial.print("B), but card only has "); Serial.print(maxPages);
      Serial.print(" user pages ("); Serial.print(maxPages * 4); Serial.println("B).");
      return false;
    }
  }

  Serial.print("Writing "); Serial.print(totalPages); Serial.println(" pages to NTAG...");

  for (uint8_t p = 0; p < totalPages; p++) {
    uint8_t pageNum = 4 + p;
    if (!nfc.ntag2xx_WritePage(pageNum, buf + (p * 4))) {
      Serial.print("[Error] Write failed at page "); Serial.println(pageNum);
      diagnoseNTAGLock(pageNum);
      return false;
    }
  }

  // Verify written pages to catch silent partial writes or protected pages
  for (uint8_t p = 0; p < totalPages; p++) {
    uint8_t pageNum = 4 + p;
    uint8_t verifyBuf[4] = { 0 };
    if (!nfc.ntag2xx_ReadPage(pageNum, verifyBuf)) {
      Serial.print("[Error] Verify read failed at page "); Serial.println(pageNum);
      diagnoseNTAGLock(pageNum);
      return false;
    }
    if (memcmp(verifyBuf, buf + (p * 4), 4) != 0) {
      Serial.print("[Error] Verify mismatch at page "); Serial.print(pageNum);
      Serial.print(": wrote "); Serial.print(bytesToHex(buf + (p * 4), 4, true));
      Serial.print(" | read "); Serial.println(bytesToHex(verifyBuf, 4, true));
      diagnoseNTAGLock(pageNum);
      return false;
    }
  }
  return true;
}

// --- MIFARE Classic NDEF Writer (Sector 1: Blocks 4, 5, 6) ---
bool writeNdefMifareClassic(uint8_t* uid, uint8_t uidLength, bool isUrl, const String& data) {
  if (!authMifareBlock(uid, uidLength, 4)) {
    Serial.println("[Error] Sector 1 auth failed (custom key).");
    diagnoseMifareSectorLock(uid, uidLength, 1);
    return false;
  }

  uint8_t buf[48] = { 0 }; // 3 blocks * 16 bytes
  size_t idx = 0;

  uint8_t recordType = isUrl ? 'U' : 'T';
  uint8_t prefixCode = 0x00;
  String body = data;

  if (isUrl) {
    if (body.startsWith("http://www."))       { prefixCode = 0x01; body = body.substring(11); }
    else if (body.startsWith("https://www.")) { prefixCode = 0x02; body = body.substring(12); }
    else if (body.startsWith("http://"))      { prefixCode = 0x03; body = body.substring(7); }
    else if (body.startsWith("https://"))     { prefixCode = 0x04; body = body.substring(8); }
    else if (body.startsWith("tel:"))         { prefixCode = 0x05; body = body.substring(4); }
    else if (body.startsWith("mailto:"))      { prefixCode = 0x06; body = body.substring(7); }
  }

  uint8_t payloadLen = isUrl ? (1 + body.length()) : (3 + body.length());
  uint8_t ndefLen = 4 + payloadLen;

  if (ndefLen + 3 > sizeof(buf)) {
    Serial.println("[Error] Too long for Sector 1 (max ~38 chars).");
    return false;
  }

  buf[idx++] = 0x03;
  buf[idx++] = ndefLen;
  buf[idx++] = 0xD1;
  buf[idx++] = 0x01;
  buf[idx++] = payloadLen;
  buf[idx++] = recordType;

  if (isUrl) {
    buf[idx++] = prefixCode;
  } else {
    buf[idx++] = 0x02;
    buf[idx++] = 'e';
    buf[idx++] = 'n';
  }

  for (size_t i = 0; i < body.length(); i++) {
    buf[idx++] = (uint8_t)body[i];
  }
  buf[idx++] = 0xFE;

  // Write Blocks 4, 5, 6 (never touch Block 7 here)
  for (uint8_t b = 0; b < 3; b++) {
    uint8_t blockNum = 4 + b;
    if (!nfc.mifareclassic_WriteDataBlock(blockNum, buf + (b * 16))) {
      Serial.print("[Error] Write failed at block "); Serial.println(blockNum);
      diagnoseMifareSectorLock(uid, uidLength, 1);
      return false;
    }
  }
  return true;
}

// --- MIFARE Classic NDEF Formatter (Sector 0 MAD + Sector 1 NDEF Key A) ---
bool formatMifareClassicNDEF(uint8_t* uid, uint8_t uidLength) {
  uint8_t defaultKey[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
  uint8_t madKey[6]     = { 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5 };
  uint8_t ndefKey[6]    = { 0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7 };

  // 1. Format Sector 0 (MAD) if still using factory default key
  if (nfc.mifareclassic_AuthenticateBlock(uid, uidLength, 0, 0, defaultKey)) {
    Serial.println("Formatting Sector 0 (MAD)...");
    if (!nfc.mifareclassic_FormatNDEF()) {
      Serial.println("[Error] mifareclassic_FormatNDEF() failed.");
      diagnoseMifareSectorLock(uid, uidLength, 0);
      return false;
    }
  } else {
    if (!reselectCard() || !nfc.mifareclassic_AuthenticateBlock(uid, uidLength, 0, 0, madKey)) {
      Serial.println("[Error] Sector 0 auth failed (locked or custom key).");
      diagnoseMifareSectorLock(uid, uidLength, 0);
      return false;
    }
    Serial.println("[Info] Sector 0 already formatted.");
  }

  // 2. Set Sector 1 trailer (Block 7) to the standard NDEF Key A for Android
  if (nfc.mifareclassic_AuthenticateBlock(uid, uidLength, 4, 0, defaultKey)) {
    Serial.println("Updating Sector 1 key to NDEF Key A...");
    uint8_t sector1Trailer[16] = {
      0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7, // Key A (NFC Forum NDEF)
      0x7F, 0x07, 0x88, 0x40,             // Standard NDEF Access Bits
      0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF  // Key B (Default)
    };
    if (!nfc.mifareclassic_WriteDataBlock(7, sector1Trailer)) {
      Serial.println("[Error] Failed to write Sector 1 trailer.");
      diagnoseMifareSectorLock(uid, uidLength, 1);
      return false;
    }
  } else {
    if (!reselectCard() || !nfc.mifareclassic_AuthenticateBlock(uid, uidLength, 4, 0, ndefKey)) {
      Serial.println("[Error] Sector 1 auth failed.");
      diagnoseMifareSectorLock(uid, uidLength, 1);
      return false;
    }
    Serial.println("[Info] Sector 1 already uses NDEF Key A.");
  }

  return true;
}

// Detects Ultralight / NTAG variant and returns the NFC Forum Type 2 CC size byte (Page 3 byte 2)
bool detectNTAGCapabilityContainer(uint8_t& outSizeByte, String& outChipName) {
  // 1. Try GET_VERSION (0x60) - supported by NTAG21x and Ultralight EV1
  //    (inListPassiveTarget() is required because readPassiveTargetID() does not set _inListedTag)
  uint8_t getVerCmd[1] = { 0x60 };
  uint8_t resp[16] = { 0 };
  uint8_t respLen = sizeof(resp);

  if (nfc.inListPassiveTarget() &&
      nfc.inDataExchange(getVerCmd, sizeof(getVerCmd), resp, &respLen) &&
      respLen >= 8 && resp[1] == 0x04) {
    uint8_t prodType = resp[2];
    uint8_t storage  = resp[6];
    if (prodType == 0x04) { // NTAG21x
      if (storage == 0x0F) { outSizeByte = 0x12; outChipName = "NTAG213"; return true; }
      if (storage == 0x11) { outSizeByte = 0x3E; outChipName = "NTAG215"; return true; }
      if (storage == 0x13) { outSizeByte = 0x6D; outChipName = "NTAG216"; return true; }
    } else if (prodType == 0x03) { // MIFARE Ultralight EV1
      if (storage == 0x0B) { outSizeByte = 0x06; outChipName = "Ultralight EV1 48B"; return true; }
      if (storage == 0x0E) { outSizeByte = 0x10; outChipName = "Ultralight EV1 128B"; return true; }
    }
  }

  // GET_VERSION failed or unknown variant -> wake card and probe memory layout
  if (!reselectCard()) return false;

  uint8_t p0[4] = { 0 };
  uint8_t p16[4] = { 0 };
  if (!nfc.ntag2xx_ReadPage(0, p0)) return false;

  // Classic MIFARE Ultralight (MF0ICU1) has only 16 pages (0-15); page 16 wraps to page 0 or fails
  if (!nfc.ntag2xx_ReadPage(16, p16)) {
    if (!reselectCard()) return false;
    outSizeByte = 0x06;
    outChipName = "Ultralight";
    return true;
  }
  if (memcmp(p0, p16, 4) == 0) {
    outSizeByte = 0x06;
    outChipName = "Ultralight";
    return true;
  }

  // Probe beyond NTAG213 / Ultralight C (both use CC size 0x12 = 144 bytes)
  uint8_t probe[4] = { 0 };
  if (!nfc.ntag2xx_ReadPage(45, probe)) {
    if (!reselectCard()) return false;
    outSizeByte = 0x12;
    outChipName = "NTAG213/UL-C";
    return true;
  }
  if (!nfc.ntag2xx_ReadPage(135, probe)) {
    if (!reselectCard()) return false;
    outSizeByte = 0x3E;
    outChipName = "NTAG215";
    return true;
  }

  outSizeByte = 0x6D;
  outChipName = "NTAG216";
  return true;
}

// Writes any 4-byte Ultralight/NTAG page (including Page 3 CC) via raw Type 2 WRITE (0xA2),
// bypassing Adafruit_PN532::ntag2xx_WritePage()'s hardcoded page < 4 guard.
// Calls inListPassiveTarget() first because readPassiveTargetID() does not set _inListedTag.
bool writeNTAGPageRaw(uint8_t page, const uint8_t* data) {
  if (!nfc.inListPassiveTarget()) {
    Serial.println("  [Debug] inListPassiveTarget() failed before raw page write.");
    return false;
  }
  uint8_t cmd[6] = { 0xA2, page, data[0], data[1], data[2], data[3] };
  uint8_t resp[4] = { 0 };
  uint8_t respLen = sizeof(resp);
  return nfc.inDataExchange(cmd, sizeof(cmd), resp, &respLen);
}

// --- Ultralight / NTAG NDEF Formatter (Page 3 Capability Container + Page 4 empty NDEF TLV) ---
bool formatNTAG_NDEF(String& outChipName) {
  uint8_t cc[4] = { 0 };
  if (!nfc.ntag2xx_ReadPage(3, cc)) {
    Serial.println("[Error] Failed to read Page 3 (Capability Container).");
    return false;
  }

  bool ccAlreadyFormatted = (cc[0] == 0xE1 && cc[2] > 0);
  bool ccBlank = (cc[0] == 0x00 && cc[1] == 0x00 && cc[2] == 0x00 && cc[3] == 0x00);

  if (ccAlreadyFormatted) {
    Serial.print("[Info] Page 3 CC already formatted: ");
    Serial.println(bytesToHex(cc, 4, true));
    if (cc[2] == 0x06)      outChipName = "Ultralight";
    else if (cc[2] == 0x10) outChipName = "Ultralight EV1";
    else if (cc[2] == 0x12) outChipName = "NTAG213/UL-C";
    else if (cc[2] == 0x3E) outChipName = "NTAG215";
    else if (cc[2] == 0x6D) outChipName = "NTAG216";
    else                    outChipName = "NTAG/UL";
  } else if (ccBlank) {
    uint8_t sizeByte = 0x06;
    if (!detectNTAGCapabilityContainer(sizeByte, outChipName)) {
      Serial.println("[Error] Could not detect Ultralight/NTAG memory size.");
      return false;
    }

    uint8_t newCC[4] = { 0xE1, 0x10, sizeByte, 0x00 };
    Serial.print("Writing Page 3 CC for "); Serial.print(outChipName);
    Serial.print(": "); Serial.println(bytesToHex(newCC, 4, true));

    if (!writeNTAGPageRaw(3, newCC)) {
      Serial.println("[Error] Failed to write Page 3 CC (card locked or moved).");
      diagnoseNTAGLock(3);
      return false;
    }

    // Verify Page 3 CC write
    uint8_t verifyCC[4] = { 0 };
    if (!nfc.ntag2xx_ReadPage(3, verifyCC) || memcmp(newCC, verifyCC, 4) != 0) {
      Serial.println("[Error] Page 3 CC verification failed.");
      diagnoseNTAGLock(3);
      return false;
    }
  } else {
    Serial.print("[Error] Page 3 has non-NDEF OTP data (");
    Serial.print(bytesToHex(cc, 4, true));
    Serial.println("); refusing to overwrite OTP page.");
    diagnoseNTAGLock(3);
    return false;
  }

  // Write empty NDEF Message TLV + Terminator TLV to Page 4 so phones recognize the tag as NDEF-ready
  uint8_t emptyNdef[4] = { 0x03, 0x00, 0xFE, 0x00 };
  if (!nfc.ntag2xx_WritePage(4, emptyNdef)) {
    Serial.println("[Error] Failed to initialize empty NDEF TLV on Page 4.");
    diagnoseNTAGLock(4);
    return false;
  }

  return true;
}

// --- NTAG Data Blanker (zeros user memory pages, preserves UID/lock/CC pages) ---
bool wipeNTAG() {
  uint8_t cc[4] = { 0 };
  uint16_t userPages = 12; // Safe default (MIFARE Ultralight: pages 4-15)

  if (nfc.ntag2xx_ReadPage(3, cc) && cc[0] == 0xE1 && cc[2] > 0) {
    userPages = (uint16_t)cc[2] * 2; // CC byte 2 is memory size in 8-byte units (2 pages each)
    if (userPages > 222) userPages = 222; // Cap at NTAG216 max user pages (pages 4-225)
  } else {
    Serial.println("[Warn] Unknown NTAG CC on page 3; blanking safe default (pages 4-15).");
  }

  Serial.print("Blanking "); Serial.print(userPages); Serial.println(" user pages on NTAG...");

  uint8_t blankPage[4] = { 0x00, 0x00, 0x00, 0x00 };
  for (uint16_t p = 0; p < userPages; p++) {
    uint8_t pageNum = 4 + p;
    if (!nfc.ntag2xx_WritePage(pageNum, blankPage)) {
      Serial.print("[Error] Blank failed at page "); Serial.println(pageNum);
      diagnoseNTAGLock(pageNum);
      return false;
    }
  }
  return true;
}

// --- MIFARE Classic Factory Wipe (Sectors 0-15) ---
bool wipeMifareSectorWithKey(uint8_t* uid, uint8_t uidLength, uint8_t sector, uint8_t keyNumber, uint8_t* key) {
  uint8_t firstBlock = sector * 4;
  uint8_t trailerBlock = firstBlock + 3;
  uint8_t startDataBlock = (sector == 0) ? 1 : firstBlock; // Never overwrite Sector 0 Block 0 (manufacturer block)

  if (!nfc.mifareclassic_AuthenticateBlock(uid, uidLength, firstBlock, keyNumber, key)) {
    return false;
  }

  uint8_t blankBlock[16] = { 0 };
  for (uint8_t b = startDataBlock; b < trailerBlock; b++) {
    if (!nfc.mifareclassic_WriteDataBlock(b, blankBlock)) {
      return false;
    }
  }

  uint8_t factoryTrailer[16] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // Key A (Factory Default)
    0xFF, 0x07, 0x80, 0x69,             // Factory Transport Access Bits
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF  // Key B (Factory Default)
  };
  if (!nfc.mifareclassic_WriteDataBlock(trailerBlock, factoryTrailer)) {
    return false;
  }

  return true;
}

bool wipeMifareClassic(uint8_t* uid, uint8_t uidLength) {
  uint8_t defaultKey[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
  uint8_t ndefKey[6]    = { 0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7 };
  uint8_t madKey[6]     = { 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5 };

  uint8_t wipedSectors = 0;
  Serial.println("Wiping MIFARE Classic to factory blank (16 sectors)...");

  for (uint8_t sector = 0; sector < 16; sector++) {
    // 1. Try Factory Key A (handles factory/transport sectors)
    if (wipeMifareSectorWithKey(uid, uidLength, sector, 0, defaultKey)) {
      wipedSectors++;
      continue;
    }
    if (!reselectCard()) {
      Serial.print("[Error] Card lost at sector "); Serial.println(sector);
      return false;
    }

    // 2. Try Factory Key B (handles NDEF MAD Sector 0 and NDEF Data Sectors)
    if (wipeMifareSectorWithKey(uid, uidLength, sector, 1, defaultKey)) {
      wipedSectors++;
      continue;
    }
    if (!reselectCard()) {
      Serial.print("[Error] Card lost at sector "); Serial.println(sector);
      return false;
    }

    // 3. Fallback: try MAD Key A (Sector 0) or NDEF Key A (Sectors 1-15)
    uint8_t* altKey = (sector == 0) ? madKey : ndefKey;
    if (wipeMifareSectorWithKey(uid, uidLength, sector, 0, altKey)) {
      wipedSectors++;
      continue;
    }
    if (!reselectCard()) {
      Serial.print("[Error] Card lost at sector "); Serial.println(sector);
      return false;
    }

    Serial.print("[Warn] Sector "); Serial.print(sector); Serial.println(" locked.");
    diagnoseMifareSectorLock(uid, uidLength, sector);
    if (sector < 15 && !reselectCard()) {
      Serial.print("[Error] Card lost after diagnosing sector "); Serial.println(sector);
      return false;
    }
  }

  Serial.print("Factory wipe complete: "); Serial.print(wipedSectors); Serial.println("/16 sectors wiped.");
  return (wipedSectors == 16);
}

// --- COPY: NTAG / Ultralight Source Reader ---
bool readSourceNTAG() {
  memset(copyBuf, 0, sizeof(copyBuf));
  memset(copyNtagCC, 0, sizeof(copyNtagCC));
  copyNtagPages = 12;

  if (!nfc.ntag2xx_ReadPage(3, copyNtagCC)) {
    Serial.println("[Error] Failed to read source Page 3 CC.");
    diagnoseNTAGLock(3);
    return false;
  }

  if (copyNtagCC[0] == 0xE1 && copyNtagCC[2] > 0) {
    copyNtagPages = (uint16_t)copyNtagCC[2] * 2;
  } else {
    uint8_t sizeByte = 0x06;
    String chipName = "";
    if (detectNTAGCapabilityContainer(sizeByte, chipName)) {
      copyNtagPages = (uint16_t)sizeByte * 2;
    }
  }
  if (copyNtagPages > 222) copyNtagPages = 222;

  Serial.print("Reading "); Serial.print(copyNtagPages); Serial.println(" user pages from source NTAG/UL...");
  for (uint16_t p = 0; p < copyNtagPages; p++) {
    uint8_t pageNum = 4 + p;
    if (!nfc.ntag2xx_ReadPage(pageNum, copyBuf + (p * 4))) {
      Serial.print("[Error] Read failed at page "); Serial.println(pageNum);
      diagnoseNTAGLock(pageNum);
      return false;
    }
  }

  copyCardType = COPY_NTAG;
  Serial.print("[Copy] Read "); Serial.print(copyNtagPages); Serial.println(" pages successfully.");
  return true;
}

// --- COPY: NTAG / Ultralight Target Writer ---
bool writeTargetNTAG() {
  uint8_t targetCC[4] = { 0 };
  if (!nfc.ntag2xx_ReadPage(3, targetCC)) {
    Serial.println("[Error] Failed to read target Page 3 CC.");
    diagnoseNTAGLock(3);
    return false;
  }

  bool targetCCBlank = (targetCC[0] == 0x00 && targetCC[1] == 0x00 && targetCC[2] == 0x00 && targetCC[3] == 0x00);
  if (targetCCBlank && copyNtagCC[0] == 0xE1) {
    uint8_t sizeByte = 0x06;
    String chipName = "NTAG/UL";
    if (!detectNTAGCapabilityContainer(sizeByte, chipName)) {
      Serial.println("[Error] Could not detect target Ultralight/NTAG size.");
      return false;
    }
    uint8_t newCC[4] = { 0xE1, 0x10, sizeByte, 0x00 };
    Serial.print("[Copy] Auto-formatting blank target Page 3 CC for "); Serial.print(chipName);
    Serial.print(": "); Serial.println(bytesToHex(newCC, 4, true));
    if (!writeNTAGPageRaw(3, newCC)) {
      Serial.println("[Error] Failed to write target Page 3 CC.");
      diagnoseNTAGLock(3);
      return false;
    }
    memcpy(targetCC, newCC, 4);
  }

  uint16_t targetPages = 12;
  if (targetCC[0] == 0xE1 && targetCC[2] > 0) {
    targetPages = (uint16_t)targetCC[2] * 2;
  } else {
    uint8_t sizeByte = 0x06;
    String chipName = "";
    if (detectNTAGCapabilityContainer(sizeByte, chipName)) {
      targetPages = (uint16_t)sizeByte * 2;
    }
  }
  if (targetPages > 222) targetPages = 222;

  if (copyNtagPages > targetPages) {
    for (size_t i = targetPages * 4; i < (size_t)copyNtagPages * 4; i++) {
      if (copyBuf[i] != 0x00) {
        Serial.print("[Error] Source data ("); Serial.print(copyNtagPages);
        Serial.print(" pages) does not fit target ("); Serial.print(targetPages); Serial.println(" pages).");
        return false;
      }
    }
  }

  uint16_t pagesToWrite = (copyNtagPages < targetPages) ? copyNtagPages : targetPages;
  Serial.print("Copying "); Serial.print(pagesToWrite); Serial.println(" pages to target NTAG/UL...");
  for (uint16_t p = 0; p < pagesToWrite; p++) {
    uint8_t pageNum = 4 + p;
    if (!nfc.ntag2xx_WritePage(pageNum, copyBuf + (p * 4))) {
      Serial.print("[Error] Copy write failed at page "); Serial.println(pageNum);
      diagnoseNTAGLock(pageNum);
      return false;
    }
  }

  // Zero any remaining pages on a larger target card so no stale data remains
  uint8_t blankPage[4] = { 0x00, 0x00, 0x00, 0x00 };
  for (uint16_t p = pagesToWrite; p < targetPages; p++) {
    uint8_t pageNum = 4 + p;
    if (!nfc.ntag2xx_WritePage(pageNum, blankPage)) {
      Serial.print("[Error] Failed to clear trailing page "); Serial.println(pageNum);
      diagnoseNTAGLock(pageNum);
      return false;
    }
  }

  return true;
}

// --- COPY: MIFARE Classic Source Reader (Sectors 0-15) ---
bool readSourceMifareClassic(uint8_t* uid, uint8_t uidLength, uint8_t& outReadSectors) {
  uint8_t defaultKey[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
  uint8_t ndefKey[6]    = { 0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7 };
  uint8_t madKey[6]     = { 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5 };

  memset(copyBuf, 0, sizeof(copyBuf));
  memset(copySectorValid, 0, sizeof(copySectorValid));
  memset(copySectorKeyType, MIFARE_KEY_FACTORY, sizeof(copySectorKeyType));
  outReadSectors = 0;

  Serial.println("Reading source MIFARE Classic (16 sectors)...");

  for (uint8_t sector = 0; sector < 16; sector++) {
    uint8_t firstBlock = sector * 4;
    bool authed = false;
    uint8_t keyStyle = MIFARE_KEY_FACTORY;

    // 1. Try Factory Key A
    if (nfc.mifareclassic_AuthenticateBlock(uid, uidLength, firstBlock, 0, defaultKey)) {
      authed = true;
      keyStyle = MIFARE_KEY_FACTORY;
    } else {
      if (!reselectCard()) {
        Serial.print("[Error] Source card lost at sector "); Serial.println(sector);
        return false;
      }
      // 2. Try MAD Key A (Sector 0) or NDEF Key A (Sectors 1-15)
      uint8_t* altKey = (sector == 0) ? madKey : ndefKey;
      if (nfc.mifareclassic_AuthenticateBlock(uid, uidLength, firstBlock, 0, altKey)) {
        authed = true;
        keyStyle = (sector == 0) ? MIFARE_KEY_MAD : MIFARE_KEY_NDEF;
      } else {
        if (!reselectCard()) {
          Serial.print("[Error] Source card lost at sector "); Serial.println(sector);
          return false;
        }
        // 3. Try Factory Key B
        if (nfc.mifareclassic_AuthenticateBlock(uid, uidLength, firstBlock, 1, defaultKey)) {
          authed = true;
          keyStyle = (sector == 0) ? MIFARE_KEY_MAD : MIFARE_KEY_NDEF;
        } else {
          if (!reselectCard()) {
            Serial.print("[Error] Source card lost at sector "); Serial.println(sector);
            return false;
          }
        }
      }
    }

    if (!authed) {
      Serial.print("[Warn] Source sector "); Serial.print(sector); Serial.println(" locked (skipping).");
      diagnoseMifareSectorLock(uid, uidLength, sector);
      if (sector < 15 && !reselectCard()) return false;
      continue;
    }

    bool sectorOk = true;
    for (uint8_t b = 0; b < 4; b++) {
      if (!nfc.mifareclassic_ReadDataBlock(firstBlock + b, copyBuf + ((firstBlock + b) * 16))) {
        sectorOk = false;
        break;
      }
    }

    if (sectorOk) {
      // Refine keyStyle from actual access bits if needed
      uint8_t* tr = copyBuf + ((firstBlock + 3) * 16);
      if (tr[6] == 0xFF && tr[7] == 0x07 && tr[8] == 0x80) {
        keyStyle = MIFARE_KEY_FACTORY;
      } else if (sector == 0 && tr[6] == 0x78 && tr[7] == 0x77 && tr[8] == 0x88) {
        keyStyle = MIFARE_KEY_MAD;
      } else if (sector > 0 && tr[6] == 0x7F && tr[7] == 0x07 && tr[8] == 0x88) {
        keyStyle = MIFARE_KEY_NDEF;
      }

      copySectorValid[sector] = true;
      copySectorKeyType[sector] = keyStyle;
      outReadSectors++;
    } else {
      Serial.print("[Warn] Read failed on source sector "); Serial.println(sector);
      if (sector < 15 && !reselectCard()) return false;
    }
  }

  Serial.print("[Copy] Read "); Serial.print(outReadSectors); Serial.println("/16 sectors from source MIFARE Classic.");
  if (outReadSectors == 0) return false;

  copyCardType = COPY_MIFARE;
  return true;
}

// --- COPY: MIFARE Classic Target Writer (Sectors 0-15, preserves Block 0 UID) ---
bool writeMifareSectorWithKey(uint8_t* uid, uint8_t uidLength, uint8_t sector, uint8_t keyNumber, uint8_t* key, const uint8_t* sectorData, const uint8_t* trailerData) {
  uint8_t firstBlock = sector * 4;
  uint8_t trailerBlock = firstBlock + 3;
  uint8_t startDataBlock = (sector == 0) ? 1 : firstBlock; // Never overwrite Sector 0 Block 0 (manufacturer UID)

  if (!nfc.mifareclassic_AuthenticateBlock(uid, uidLength, firstBlock, keyNumber, key)) {
    return false;
  }

  for (uint8_t b = startDataBlock; b < trailerBlock; b++) {
    uint8_t offset = (b - firstBlock) * 16;
    if (!nfc.mifareclassic_WriteDataBlock(b, (uint8_t*)(sectorData + offset))) {
      return false;
    }
  }

  if (!nfc.mifareclassic_WriteDataBlock(trailerBlock, (uint8_t*)trailerData)) {
    return false;
  }

  return true;
}

bool writeTargetMifareClassic(uint8_t* uid, uint8_t uidLength, uint8_t& outWrittenSectors, uint8_t& outExpectedSectors) {
  uint8_t defaultKey[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
  uint8_t ndefKey[6]    = { 0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7 };
  uint8_t madKey[6]     = { 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5 };

  const uint8_t factoryTrailer[16] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x07, 0x80, 0x69,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
  };
  const uint8_t madTrailer[16] = {
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
    0x78, 0x77, 0x88, 0xC1,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
  };
  const uint8_t ndefTrailer[16] = {
    0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7,
    0x7F, 0x07, 0x88, 0x40,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
  };

  outWrittenSectors = 0;
  outExpectedSectors = 0;
  Serial.println("Writing copied data to target MIFARE Classic...");
  Serial.println("(Note: Hardware UID in Sector 0 Block 0 is read-only and not cloned.)");

  for (uint8_t sector = 0; sector < 16; sector++) {
    if (!copySectorValid[sector]) continue;
    outExpectedSectors++;

    const uint8_t* sectorData = copyBuf + (sector * 64);
    const uint8_t* targetTrailer = factoryTrailer;
    if (copySectorKeyType[sector] == MIFARE_KEY_MAD)       targetTrailer = madTrailer;
    else if (copySectorKeyType[sector] == MIFARE_KEY_NDEF) targetTrailer = ndefTrailer;

    // 1. Try Factory Key A
    if (writeMifareSectorWithKey(uid, uidLength, sector, 0, defaultKey, sectorData, targetTrailer)) {
      outWrittenSectors++;
      continue;
    }
    if (!reselectCard()) {
      Serial.print("[Error] Target card lost at sector "); Serial.println(sector);
      return false;
    }

    // 2. Try Factory Key B (handles already NDEF-formatted target cards)
    if (writeMifareSectorWithKey(uid, uidLength, sector, 1, defaultKey, sectorData, targetTrailer)) {
      outWrittenSectors++;
      continue;
    }
    if (!reselectCard()) {
      Serial.print("[Error] Target card lost at sector "); Serial.println(sector);
      return false;
    }

    // 3. Fallback: MAD Key A (Sector 0) or NDEF Key A (Sectors 1-15)
    uint8_t* altKey = (sector == 0) ? madKey : ndefKey;
    if (writeMifareSectorWithKey(uid, uidLength, sector, 0, altKey, sectorData, targetTrailer)) {
      outWrittenSectors++;
      continue;
    }
    if (!reselectCard()) {
      Serial.print("[Error] Target card lost at sector "); Serial.println(sector);
      return false;
    }

    Serial.print("[Warn] Target sector "); Serial.print(sector); Serial.println(" locked.");
    diagnoseMifareSectorLock(uid, uidLength, sector);
    if (sector < 15 && !reselectCard()) {
      Serial.print("[Error] Target card lost after diagnosing sector "); Serial.println(sector);
      return false;
    }
  }

  Serial.print("[Copy] Wrote "); Serial.print(outWrittenSectors); Serial.print("/");
  Serial.print(outExpectedSectors); Serial.println(" sectors to target MIFARE Classic.");
  return (outExpectedSectors > 0 && outWrittenSectors == outExpectedSectors);
}

// --- NDEF Parser ---
bool parseNDEF(const uint8_t* buf, size_t len, String& outLabel, String& outPayload) {
  size_t i = 0;
  while (i < len) {
    uint8_t tag = buf[i++];
    if (tag == 0x00) continue;
    if (tag == 0xFE || i >= len) return false;

    uint16_t tlvLen = buf[i++];
    if (tlvLen == 0xFF) {
      if (i + 1 >= len) return false;
      tlvLen = ((uint16_t)buf[i] << 8) | buf[i + 1];
      i += 2;
    }

    if (tag == 0x03) {
      if (tlvLen == 0) continue;
      if (i + 3 > len) return false;
      uint8_t header = buf[i++];
      uint8_t tnf = header & 0x07;
      bool isShortRecord = (header & 0x10) != 0;
      bool hasIdLength   = (header & 0x08) != 0;
      uint8_t typeLen = buf[i++];

      uint32_t payloadLen = 0;
      if (isShortRecord) {
        if (i >= len) return false;
        payloadLen = buf[i++];
      } else {
        if (i + 3 >= len) return false;
        payloadLen = ((uint32_t)buf[i] << 24) | ((uint32_t)buf[i + 1] << 16) |
                     ((uint32_t)buf[i + 2] << 8) | buf[i + 3];
        i += 4;
      }

      uint8_t idLen = hasIdLength ? buf[i++] : 0;
      if (i + typeLen + idLen > len) return false;

      String recType = "";
      for (uint8_t t = 0; t < typeLen; t++) recType += (char)buf[i++];
      i += idLen;

      size_t avail = (i < len) ? (len - i) : 0;
      if (avail < payloadLen) {
        Serial.print("[Warn] NDEF payload truncated: record expects ");
        Serial.print(payloadLen); Serial.print(" bytes, only ");
        Serial.print(avail); Serial.print(" available (total read=");
        Serial.print(len); Serial.println("B).");
      }
      size_t payLen = (payloadLen < avail) ? payloadLen : avail;
      if (payLen == 0) return false;

      if (tnf == 0x01 && recType == "U") {
        outLabel = "NDEF URL:";
        outPayload = getUriPrefix(buf[i]);
        for (size_t p = 1; p < payLen; p++) outPayload += (char)buf[i + p];
        return true;
      }
      if (tnf == 0x01 && recType == "T") {
        uint8_t langLen = buf[i] & 0x3F;
        if (1 + langLen >= payLen) return false;
        outLabel = "NDEF Text:";
        outPayload = "";
        for (size_t p = 1 + langLen; p < payLen; p++) outPayload += (char)buf[i + p];
        return true;
      }

      outLabel = "NDEF (" + recType + "):";
      outPayload = extractPrintableText(buf + i, payLen);
      return true;
    } else {
      i += tlvLen;
    }
  }
  return false;
}

void displayParsedOrRaw(const String& header, const String& uidStr, const uint8_t* mem, size_t memLen) {
  String label, payload;
  lastCardUid = uidStr;
  if (parseNDEF(mem, memLen, label, payload)) {
    Serial.print("Decoded "); Serial.print(label); Serial.print(" "); Serial.println(payload);
    renderOLED(header, "UID: " + uidStr, label, payload);
    lastCardData = label + " " + payload;
    lastStatus = "Read " + header + " (" + uidStr + ")";
    addWebLog("Read " + uidStr + " -> " + lastCardData);
  } else {
    String text = extractPrintableText(mem, memLen);
    if (text.length() > 0) {
      Serial.print("Raw ASCII: "); Serial.println(text);
      renderOLED(header, "UID: " + uidStr, "Raw ASCII:", text);
      lastCardData = "Raw ASCII: " + text;
      lastStatus = "Read " + header + " (" + uidStr + ")";
      addWebLog("Read " + uidStr + " -> " + lastCardData);
    } else {
      String hexPreview = bytesToHex(mem, min((size_t)16, memLen), false);
      Serial.print("Raw Hex: "); Serial.println(hexPreview);
      renderOLED(header, "UID: " + uidStr, "Raw Hex:", hexPreview);
      lastCardData = "Raw Hex: " + hexPreview;
      lastStatus = "Read " + header + " (" + uidStr + ")";
      addWebLog("Read " + uidStr + " -> " + lastCardData);
    }
  }
}

void readNTAG(const String& uidStr) {
  uint8_t userMem[256] = { 0 };
  size_t bytesRead = 0;

  uint16_t maxPages = 32; // Default up to 128B if CC is unreadable
  uint8_t cc[4] = { 0 };
  lastCardUid = uidStr;
  lastCardType = "NTAG / Ultralight";
  if (nfc.ntag2xx_ReadPage(3, cc) && cc[0] == 0xE1 && cc[2] > 0) {
    maxPages = (uint16_t)cc[2] * 2;
    if (maxPages > 64) maxPages = 64; // Cap at userMem buffer size (256B)
    if (cc[2] == 0x06)      lastCardType = "MIFARE Ultralight (48B)";
    else if (cc[2] == 0x10) lastCardType = "Ultralight EV1 (128B)";
    else if (cc[2] == 0x12) lastCardType = "NTAG213 / UL-C (144B)";
    else if (cc[2] == 0x3E) lastCardType = "NTAG215 (496B)";
    else if (cc[2] == 0x6D) lastCardType = "NTAG216 (872B)";
  }

  for (uint16_t p = 0; p < maxPages; p++) {
    uint8_t page = 4 + p;
    uint8_t pageBuf[4] = { 0 };
    bool ok = nfc.ntag2xx_ReadPage(page, pageBuf);
    if (!ok) {
      // Retry once after reselecting card in case of transient RF/SPI hiccup
      if (reselectCard()) {
        ok = nfc.ntag2xx_ReadPage(page, pageBuf);
      }
    }
    if (ok) {
      memcpy(userMem + bytesRead, pageBuf, 4);
      bytesRead += 4;
      bool foundTerm = false;
      for (int b = 0; b < 4; b++) if (pageBuf[b] == 0xFE) foundTerm = true;
      if (foundTerm) break;
    } else {
      Serial.print("[Debug] NTAG read stopped at page "); Serial.print(page);
      Serial.print(" (read "); Serial.print(bytesRead); Serial.println("B so far).");
      diagnoseNTAGLock(page);
      break;
    }
  }

  String header = "NTAG #" + String(scanCount);
  if (bytesRead == 0) {
    renderOLED(header, "UID: " + uidStr, "Read Error:", "Could not read pages");
    lastCardData = "Read Error: Could not read pages";
    lastStatus = "Read failed on " + uidStr;
    addWebLog("Read error on NTAG " + uidStr);
    return;
  }
  displayParsedOrRaw(header, uidStr, userMem, bytesRead);
}

void readMifareClassic(uint8_t* uid, uint8_t uidLength, const String& uidStr) {
  String header = "MIFARE #" + String(scanCount);
  lastCardUid = uidStr;
  lastCardType = "MIFARE Classic 1K";

  if (!authMifareBlock(uid, uidLength, 4)) {
    Serial.println("Sector 1 locked (custom key).");
    renderOLED(header, "UID: " + uidStr, "Sector 1 Locked:", "Custom key required");
    lastCardData = "Sector 1 Locked (Custom key required)";
    lastStatus = "Sector 1 locked on " + uidStr;
    addWebLog("MIFARE " + uidStr + " -> Sector 1 locked");
    return;
  }

  uint8_t sectorData[48] = { 0 };
  size_t bytesRead = 0;
  for (uint8_t block = 4; block <= 6; block++) {
    uint8_t blockBuf[16] = { 0 };
    if (nfc.mifareclassic_ReadDataBlock(block, blockBuf)) {
      memcpy(sectorData + bytesRead, blockBuf, 16);
      bytesRead += 16;
    }
  }

  if (bytesRead == 0) {
    renderOLED(header, "UID: " + uidStr, "Read Error:", "Failed to read blocks");
    lastCardData = "Read Error: Failed to read blocks";
    lastStatus = "Read failed on " + uidStr;
    addWebLog("Read error on MIFARE " + uidStr);
    return;
  }
  displayParsedOrRaw(header, uidStr, sectorData, bytesRead);
}

// --- Integrated Web Server UI (PROGMEM) ---
const char INDEX_HTML[] PROGMEM = R"rawliteral(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Manny's PN532 NFC Console</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --border:#334155; --text:#f1f5f9; --muted:#94a3b8;
          --blue:#3b82f6; --green:#22c55e; --amber:#f59e0b; --red:#ef4444; --purple:#a855f7; }
  * { box-sizing:border-box; }
  body { margin:0; padding:16px; background:var(--bg); color:var(--text);
         font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  .wrap { max-width:680px; margin:0 auto; display:grid; gap:14px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }
  h1 { margin:0 0 6px; font-size:1.3rem; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; }
  h2 { margin:0 0 10px; font-size:0.95rem; color:var(--muted); text-transform:uppercase; letter-spacing:.05em; }
  .meta { font-size:.82rem; color:var(--muted); display:flex; gap:14px; flex-wrap:wrap; }
  .badge { display:inline-block; padding:4px 10px; border-radius:999px; font-size:.82rem; font-weight:700; background:var(--blue); color:#fff; }
  .badge.read { background:#0ea5e9; }
  .badge.write { background:var(--green); }
  .badge.format { background:var(--amber); color:#111; }
  .badge.wipe { background:var(--red); }
  .badge.copy { background:var(--purple); }
  .status-box { margin-top:10px; padding:10px 12px; border-radius:8px; background:#0b1220; border:1px solid var(--border); font-size:.9rem; word-break:break-word; }
  .kv { display:grid; grid-template-columns:92px 1fr; gap:6px 10px; font-size:.9rem; }
  .kv .k { color:var(--muted); }
  .kv .v { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; word-break:break-word; }
  .row { display:flex; gap:8px; margin-bottom:10px; }
  input[type=text] { flex:1; padding:10px 12px; border-radius:8px; border:1px solid var(--border);
                     background:#0b1220; color:var(--text); font-size:.95rem; min-width:0; }
  input[type=text]:focus { outline:none; border-color:var(--blue); }
  button { padding:10px 14px; border:none; border-radius:8px; font-weight:600; font-size:.9rem;
           color:#fff; cursor:pointer; transition:opacity .15s, transform .05s; }
  button:hover { opacity:.9; }
  button:active { transform:scale(.98); }
  .btn-blue { background:var(--blue); }
  .btn-green { background:var(--green); color:#052e16; }
  .btn-amber { background:var(--amber); color:#111; }
  .btn-red { background:var(--red); }
  .btn-purple { background:var(--purple); }
  .btn-gray { background:#475569; }
  .btn-grid { display:grid; grid-template-columns:repeat(2,1fr); gap:10px; }
  @media (min-width:520px) { .btn-grid { grid-template-columns:repeat(4,1fr); } }
  .hint { font-size:.78rem; color:var(--muted); margin:-6px 0 10px; }
  pre.log { margin:0; padding:10px; border-radius:8px; background:#0b1220; border:1px solid var(--border);
            font-size:.8rem; line-height:1.45; max-height:200px; overflow-y:auto; white-space:pre-wrap; word-break:break-word; color:#cbd5e1; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>
      <span>Manny's PN532 NFC</span>
      <span id="modeBadge" class="badge read">READ</span>
    </h1>
    <div class="meta">
      <span>IP: <b id="ip">-</b></span>
      <span>Uptime: <b id="uptime">00:00:00</b></span>
      <span>Scans: <b id="scans">0</b></span>
    </div>
    <div id="statusBox" class="status-box">Connecting...</div>
  </div>

  <div class="card">
    <h2>Last Scanned Card</h2>
    <div class="kv">
      <div class="k">UID</div><div class="v" id="uid">-</div>
      <div class="k">Card Type</div><div class="v" id="cardType">-</div>
      <div class="k">Data</div><div class="v" id="cardData">-</div>
    </div>
  </div>

  <div class="card">
    <h2>Write NDEF Payload</h2>
    <div class="row">
      <input id="textInput" type="text" maxlength="110" placeholder="Enter plain text (1-110 chars)">
      <button class="btn-blue" onclick="sendWrite('TEXT','textInput')">Write Text</button>
    </div>
    <div class="hint" id="textCount">0 / 110 chars</div>

    <div class="row">
      <input id="urlInput" type="text" maxlength="110" placeholder="https://example.com or spotify:playlist:...">
      <button class="btn-green" onclick="sendWrite('URL','urlInput')">Write URL</button>
    </div>
    <div class="hint" id="urlCount">0 / 110 chars</div>
  </div>

  <div class="card">
    <h2>Card Operations</h2>
    <div class="btn-grid">
      <button class="btn-amber"  onclick="sendCmd('FORMAT')">Format NDEF</button>
      <button class="btn-red"    onclick="sendCmd('WIPE')">Wipe Card</button>
      <button class="btn-purple" onclick="sendCmd('COPY')">Copy Card</button>
      <button class="btn-gray"   onclick="sendCmd('CANCEL')">Cancel / Read</button>
    </div>
  </div>

  <div class="card">
    <h2>Activity Log</h2>
    <pre id="logBox" class="log">Waiting for events...</pre>
  </div>
</div>

<script>
const $ = id => document.getElementById(id);
$('textInput').addEventListener('input', e => $('textCount').textContent = e.target.value.length + ' / 110 chars');
$('urlInput').addEventListener('input',  e => $('urlCount').textContent  = e.target.value.length + ' / 110 chars');

window.sendCmd = async (cmd, data = '') => {
  try {
    const body = new URLSearchParams({ cmd, data });
    const res = await fetch('/api/mode', { method: 'POST', body });
    const j = await res.json();
    $('statusBox').textContent = j.message || (j.ok ? 'OK' : 'Error');
    refreshStatus();
  } catch (e) {
    $('statusBox').textContent = 'Request failed: ' + e;
  }
};

window.sendWrite = (cmd, inputId) => {
  const val = $(inputId).value.trim();
  if (!val) { $('statusBox').textContent = 'Please enter a value first.'; return; }
  window.sendCmd(cmd, val);
};

const badgeClass = (mode) => {
  if (mode.startsWith('WRITE')) return 'badge write';
  if (mode.startsWith('FORMAT')) return 'badge format';
  if (mode.startsWith('WIPE')) return 'badge wipe';
  if (mode.startsWith('COPY')) return 'badge copy';
  return 'badge read';
};

const refreshStatus = async () => {
  try {
    const res = await fetch('/api/status');
    const s = await res.json();
    const b = $('modeBadge');
    b.textContent = s.mode;
    b.className = badgeClass(s.mode);
    $('ip').textContent = s.ip;
    $('uptime').textContent = s.uptime;
    $('scans').textContent = s.scanCount;
    $('statusBox').textContent = s.status;
    $('uid').textContent = s.uid;
    $('cardType').textContent = s.cardType;
    $('cardData').textContent = s.cardData;
    const logEl = $('logBox');
    logEl.textContent = s.log || 'No events yet.';
    logEl.scrollTop = logEl.scrollHeight;
  } catch (e) {}
};

refreshStatus();
setInterval(refreshStatus, 1200);
</script>
</body>
</html>
)rawliteral";

void handleRoot() {
  server.send_P(200, "text/html", INDEX_HTML);
}

void handleApiStatus() {
  unsigned long sec = millis() / 1000;
  char upBuf[16];
  snprintf(upBuf, sizeof(upBuf), "%02lu:%02lu:%02lu", sec / 3600, (sec / 60) % 60, sec % 60);

  String logJoined = "";
  for (int i = 0; i < webLogCount; i++) {
    if (i > 0) logJoined += "\n";
    logJoined += webLogLines[i];
  }

  String json = "{";
  json += "\"mode\":\""      + jsonEscape(getModeName()) + "\",";
  json += "\"pending\":\""   + jsonEscape(pendingData) + "\",";
  json += "\"status\":\""    + jsonEscape(lastStatus) + "\",";
  json += "\"scanCount\":"   + String(scanCount) + ",";
  json += "\"uid\":\""       + jsonEscape(lastCardUid) + "\",";
  json += "\"cardType\":\""  + jsonEscape(lastCardType) + "\",";
  json += "\"cardData\":\""  + jsonEscape(lastCardData) + "\",";
  json += "\"uptime\":\""    + String(upBuf) + "\",";
  json += "\"ip\":\""        + (wifiConnected ? WiFi.localIP().toString() : String("Offline")) + "\",";
  json += "\"log\":\""       + jsonEscape(logJoined) + "\"";
  json += "}";

  server.send(200, "application/json", json);
}

void handleApiMode() {
  String cmd  = server.hasArg("cmd")  ? server.arg("cmd")  : "";
  String data = server.hasArg("data") ? server.arg("data") : "";
  cmd.trim();

  String fullCmd = cmd;
  if (cmd.equalsIgnoreCase("TEXT") || cmd.equalsIgnoreCase("URL")) {
    fullCmd = cmd + ":" + data;
  }

  String msg;
  bool ok = processCommand(fullCmd, msg);

  String json = "{";
  json += "\"ok\":"        + String(ok ? "true" : "false") + ",";
  json += "\"mode\":\""    + jsonEscape(getModeName()) + "\",";
  json += "\"message\":\"" + jsonEscape(msg) + "\"";
  json += "}";

  server.send(ok ? 200 : 400, "application/json", json);
}

void handleNotFound() {
  String message = "File Not Found\n\nURI: " + server.uri();
  message += "\nMethod: " + String((server.method() == HTTP_GET) ? "GET" : "POST");
  server.send(404, "text/plain", message);
}

void initWebServer() {
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  Serial.print("Connecting to WiFi: "); Serial.println(WIFI_SSID);
  renderOLED("Manny's PN532", "Connecting WiFi...", WIFI_SSID, "Please wait...");

  unsigned long startMs = millis();
  while (WiFi.status() != WL_CONNECTED && (millis() - startMs) < 15000) {
    delay(500);
    Serial.print(".");
  }
  Serial.println("");

  if (WiFi.status() == WL_CONNECTED) {
    wifiConnected = true;
    Serial.print("Connected! IP address: "); Serial.println(WiFi.localIP());
    if (MDNS.begin("pn532")) {
      Serial.println("mDNS responder started: http://pn532.local");
    }
    server.on("/", HTTP_GET, handleRoot);
    server.on("/api/status", HTTP_GET, handleApiStatus);
    server.on("/api/mode", HTTP_POST, handleApiMode);
    server.on("/api/mode", HTTP_GET, handleApiMode);
    server.onNotFound(handleNotFound);
    server.begin();
    Serial.println("HTTP server started on port 80.");
    addWebLog("Web server ready at http://" + WiFi.localIP().toString());
  } else {
    wifiConnected = false;
    Serial.println("[Warn] WiFi connection timed out. Continuing in offline Serial/OLED mode.");
    addWebLog("WiFi offline (check SSID/PASS)");
  }
}

void setup() {
  Serial.begin(115200);
  delay(100);

  Wire.begin(I2C_SDA, I2C_SCL);
  if (!display.begin(SSD1306_SWITCHCAPVCC, OLED_ADDRESS)) {
    Serial.println("SSD1306 allocation failed.");
    while (true) delay(10);
  }

  nfc.begin();
  if (!nfc.getFirmwareVersion()) {
    Serial.println("Didn't find PN53x board!");
    renderOLED("ERROR", "PN532 not found", "Check SPI wiring", "");
    while (true) delay(10);
  }

  nfc.SAMConfig();
  initWebServer();
  showReadyScreen();
  Serial.println("Ready! Commands: TEXT:<msg> | URL:<link> | FORMAT | WIPE | COPY | CANCEL");
}

void loop() {
  if (wifiConnected) {
    server.handleClient();
  }
  checkSerialCommands();

  // Non-blocking cooldown after a card interaction so the web server stays responsive
  if (millis() - lastCardTime < CARD_COOLDOWN_MS) {
    delay(2);
    return;
  }

  uint8_t uid[7] = { 0 };
  uint8_t uidLength = 0;

  if (nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, uid, &uidLength, 50)) {
    lastCardTime = millis();
    String uidStr = bytesToHex(uid, uidLength, false);

    if (currentMode != MODE_READ) {
      if (currentMode == MODE_FORMAT) {
        if (uidLength == 4) {
          if (formatMifareClassicNDEF(uid, uidLength)) {
            lastStatus = "Formatted MIFARE Classic (" + uidStr + "). Back to READ.";
            addWebLog("[OK] " + lastStatus);
            Serial.println("[Success] MIFARE Classic NDEF-formatted! Returning to READ mode.");
            renderOLED("FORMAT SUCCESS!", "UID: " + uidStr, "MIFARE Classic", "Ready for NDEF");
            currentMode = MODE_READ;
          } else {
            lastStatus = "FORMAT failed on MIFARE " + uidStr + " (check Serial).";
            addWebLog("[Fail] " + lastStatus);
            renderOLED("FORMAT FAILED", "Card locked or", "moved too fast.", "Check Serial.");
          }
        } else if (uidLength == 7) {
          String chipName = "NTAG/UL";
          if (formatNTAG_NDEF(chipName)) {
            lastStatus = "Formatted " + chipName + " (" + uidStr + "). Back to READ.";
            addWebLog("[OK] " + lastStatus);
            Serial.println("[Success] " + chipName + " NDEF-formatted! Returning to READ mode.");
            renderOLED("FORMAT SUCCESS!", "UID: " + uidStr, chipName, "Page 3 CC + NDEF OK");
            currentMode = MODE_READ;
          } else {
            lastStatus = "FORMAT failed on " + uidStr + " (locked/OTP/moved).";
            addWebLog("[Fail] " + lastStatus);
            renderOLED("FORMAT FAILED", "Locked, OTP set,", "or moved too fast.", "Check Serial.");
          }
        } else {
          lastStatus = "FORMAT error: unsupported UID length.";
          addWebLog("[Error] " + lastStatus);
          Serial.println("[Error] Unsupported UID length for FORMAT.");
          renderOLED("FORMAT FAILED", "Unsupported card", "UID: " + uidStr, "Unknown UID length");
        }
        return;
      }

      if (currentMode == MODE_WIPE) {
        if (uidLength == 4) {
          renderOLED("WIPING MIFARE...", "UID: " + uidStr, "Hold card steady", "Resetting 16 sectors");
          if (wipeMifareClassic(uid, uidLength)) {
            lastStatus = "Factory-wiped MIFARE Classic (" + uidStr + "). Back to READ.";
            addWebLog("[OK] " + lastStatus);
            Serial.println("[Success] MIFARE Classic factory-wiped! Returning to READ mode.");
            renderOLED("WIPE SUCCESS!", "UID: " + uidStr, "MIFARE Classic", "Factory blank!");
            currentMode = MODE_READ;
          } else {
            lastStatus = "WIPE failed on MIFARE " + uidStr + " (locked sectors or moved).";
            addWebLog("[Fail] " + lastStatus);
            renderOLED("WIPE FAILED", "Locked sectors or", "moved too fast.", "Check Serial.");
          }
        } else if (uidLength == 7) {
          renderOLED("BLANKING NTAG...", "UID: " + uidStr, "Hold card steady", "Clearing user pages");
          if (wipeNTAG()) {
            lastStatus = "Blanked NTAG/UL data (" + uidStr + "). Back to READ.";
            addWebLog("[OK] " + lastStatus);
            Serial.println("[Success] NTAG data blanked! Returning to READ mode.");
            renderOLED("WIPE SUCCESS!", "UID: " + uidStr, "NTAG Card", "Data blanked!");
            currentMode = MODE_READ;
          } else {
            lastStatus = "WIPE failed on NTAG " + uidStr + " (locked or moved).";
            addWebLog("[Fail] " + lastStatus);
            renderOLED("WIPE FAILED", "Card locked or", "moved too fast.", "Check Serial.");
          }
        } else {
          lastStatus = "WIPE error: unsupported UID length.";
          addWebLog("[Error] " + lastStatus);
          Serial.println("[Error] Unsupported UID length for wiping.");
          renderOLED("WIPE FAILED", "Unsupported card", "UID: " + uidStr, "Unknown UID length");
        }
        return;
      }

      if (currentMode == MODE_COPY_READ) {
        if (uidLength == 4) {
          renderOLED("COPY READ (1/2)", "UID: " + uidStr, "Reading MIFARE...", "Hold card steady");
          uint8_t readSectors = 0;
          if (readSourceMifareClassic(uid, uidLength, readSectors)) {
            memcpy(copySourceUid, uid, uidLength);
            copySourceUidLen = uidLength;
            currentMode = MODE_COPY_WRITE;
            lastStatus = "Read MIFARE " + uidStr + " (" + String(readSectors) + "/16 sectors). Tap TARGET MIFARE card!";
            addWebLog("[Copy 1/2] " + lastStatus);
            Serial.print("[Copy] Step 2/2: Remove source and tap TARGET MIFARE Classic card (");
            Serial.print(readSectors); Serial.println("/16 sectors queued)...");
            renderOLED("COPY MODE (2/2)", "Src: " + uidStr, "Tap TARGET MIFARE", String(readSectors) + "/16 sectors ready");
          } else {
            lastStatus = "COPY read failed on MIFARE " + uidStr + ".";
            addWebLog("[Fail] " + lastStatus);
            renderOLED("COPY READ FAILED", "Locked or moved", "too fast.", "Check Serial.");
          }
        } else if (uidLength == 7) {
          renderOLED("COPY READ (1/2)", "UID: " + uidStr, "Reading NTAG/UL...", "Hold card steady");
          if (readSourceNTAG()) {
            memcpy(copySourceUid, uid, uidLength);
            copySourceUidLen = uidLength;
            currentMode = MODE_COPY_WRITE;
            lastStatus = "Read NTAG/UL " + uidStr + " (" + String(copyNtagPages) + " pages). Tap TARGET NTAG/UL card!";
            addWebLog("[Copy 1/2] " + lastStatus);
            Serial.print("[Copy] Step 2/2: Remove source and tap TARGET NTAG/UL card (");
            Serial.print(copyNtagPages); Serial.println(" pages queued)...");
            renderOLED("COPY MODE (2/2)", "Src: " + uidStr, "Tap TARGET NTAG", String(copyNtagPages) + " pages ready");
          } else {
            lastStatus = "COPY read failed on NTAG/UL " + uidStr + ".";
            addWebLog("[Fail] " + lastStatus);
            renderOLED("COPY READ FAILED", "Locked or moved", "too fast.", "Check Serial.");
          }
        } else {
          lastStatus = "COPY error: unsupported UID length.";
          addWebLog("[Error] " + lastStatus);
          Serial.println("[Error] Unsupported UID length for COPY.");
          renderOLED("COPY READ FAILED", "Unsupported card", "UID: " + uidStr, "Unknown UID length");
        }
        return;
      }

      if (currentMode == MODE_COPY_WRITE) {
        // Prevent accidentally overwriting the source card before the user removes it
        if (uidLength == copySourceUidLen && memcmp(uid, copySourceUid, uidLength) == 0) {
          lastStatus = "Same card detected! Remove source card and tap a DIFFERENT target.";
          Serial.println("[Info] Source card still detected! Remove it and tap a DIFFERENT target card.");
          renderOLED("SAME CARD!", "Remove source card", "Tap a DIFFERENT", "target card now!");
          return;
        }

        if (copyCardType == COPY_MIFARE) {
          if (uidLength != 4) {
            lastStatus = "Type mismatch: tap a 4-byte MIFARE Classic target card.";
            addWebLog("[Warn] " + lastStatus);
            Serial.println("[Error] Type mismatch: source is MIFARE Classic (4-byte UID). Tap a MIFARE Classic target.");
            renderOLED("TYPE MISMATCH!", "Need MIFARE Classic", "Target: " + uidStr, "Tap 4-byte card");
            return;
          }
          renderOLED("COPYING MIFARE..", "UID: " + uidStr, "Hold card steady", "Writing sectors...");
          uint8_t written = 0, expected = 0;
          if (writeTargetMifareClassic(uid, uidLength, written, expected)) {
            lastStatus = "Copied MIFARE to " + uidStr + " (" + String(written) + "/" + String(expected) + " sectors). Back to READ.";
            addWebLog("[OK] " + lastStatus);
            Serial.println("[Success] MIFARE Classic copied! Returning to READ mode.");
            renderOLED("COPY SUCCESS!", "UID: " + uidStr, "MIFARE Classic", String(written) + "/" + String(expected) + " sectors copied");
            currentMode = MODE_READ;
            copyCardType = COPY_NONE;
            copySourceUidLen = 0;
          } else {
            lastStatus = "COPY failed on target MIFARE " + uidStr + ".";
            addWebLog("[Fail] " + lastStatus);
            renderOLED("COPY FAILED", "Locked target or", "moved too fast.", "Check Serial.");
          }
        } else if (copyCardType == COPY_NTAG) {
          if (uidLength != 7) {
            lastStatus = "Type mismatch: tap a 7-byte NTAG/Ultralight target card.";
            addWebLog("[Warn] " + lastStatus);
            Serial.println("[Error] Type mismatch: source is NTAG/Ultralight (7-byte UID). Tap an NTAG/UL target.");
            renderOLED("TYPE MISMATCH!", "Need NTAG/Ultralight", "Target: " + uidStr, "Tap 7-byte card");
            return;
          }
          renderOLED("COPYING NTAG...", "UID: " + uidStr, "Hold card steady", "Writing pages...");
          if (writeTargetNTAG()) {
            lastStatus = "Copied NTAG/UL to " + uidStr + " (" + String(copyNtagPages) + " pages). Back to READ.";
            addWebLog("[OK] " + lastStatus);
            Serial.println("[Success] NTAG/Ultralight copied! Returning to READ mode.");
            renderOLED("COPY SUCCESS!", "UID: " + uidStr, "NTAG/Ultralight", String(copyNtagPages) + " pages copied");
            currentMode = MODE_READ;
            copyCardType = COPY_NONE;
            copySourceUidLen = 0;
          } else {
            lastStatus = "COPY failed on target NTAG/UL " + uidStr + ".";
            addWebLog("[Fail] " + lastStatus);
            renderOLED("COPY FAILED", "Locked, too small,", "or moved too fast.", "Check Serial.");
          }
        }
        return;
      }

      bool ok = false;
      if (uidLength == 7) {
        ok = writeNdefNTAG(currentMode == MODE_WRITE_URL, pendingData);
      } else if (uidLength == 4) {
        ok = writeNdefMifareClassic(uid, uidLength, currentMode == MODE_WRITE_URL, pendingData);
      } else {
        Serial.println("[Error] Unsupported UID length for writing.");
      }

      if (ok) {
        lastStatus = "Wrote \"" + pendingData + "\" to " + uidStr + ". Back to READ.";
        addWebLog("[OK] " + lastStatus);
        Serial.println("[Success] NDEF written! Returning to READ mode.");
        renderOLED("WRITE SUCCESS!", "UID: " + uidStr, "Wrote:", pendingData);
        currentMode = MODE_READ;
        pendingData = "";
      } else {
        lastStatus = "WRITE failed on " + uidStr + " (locked, too long, or moved).";
        addWebLog("[Fail] " + lastStatus);
        renderOLED("WRITE FAILED", "Locked, too long,", "or moved too fast.", "Check Serial.");
      }
      return;
    }

    // Normal Read Mode
    scanCount++;
    Serial.println("\n--- Card Detected ---");
    Serial.print("UID: "); Serial.println(bytesToHex(uid, uidLength, true));

    if (uidLength == 7) {
      readNTAG(uidStr);
    } else if (uidLength == 4) {
      readMifareClassic(uid, uidLength, uidStr);
    } else {
      lastCardUid = uidStr;
      lastCardType = "Unknown";
      lastCardData = "Unsupported UID length";
      lastStatus = "Unsupported card: " + uidStr;
      addWebLog("Unsupported card " + uidStr);
      renderOLED("CARD #" + String(scanCount), "UID: " + uidStr, "Unsupported:", "Unknown UID length");
    }
  }
}