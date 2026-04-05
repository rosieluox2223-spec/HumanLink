<<<<<<< HEAD
=======
/**
 * HumanLink Firmware — Safe Enclave Main
 *
 * State machine:
 *   IDLE → (JSON cmd received on USB Serial) → AUTHORIZING
 *   AUTHORIZING:
 *     1. Parse H_doc + display info from JSON
 *     2. Show action summary on Serial (future: OLED)
 *     3. Fetch sensor SN (used in signed payload)
 *     4. Run JM-101 AutoIdentify (blocks until finger or timeout)
 *     5. Build signedHash = SHA-256(matched_id ‖ score ‖ sensor_sn ‖ h_doc)
 *     6. ATECC608A.sign(signedHash) → ECDSA-P256 signature
 *     7. Send JSON response to PC SDK
 *   IDLE
 *
 * USB Serial framing: newline-delimited JSON (max 512 bytes per message)
 *
 * Input example:
 *   {"cmd":"auth","h_doc":"aabbcc...","nonce":"deadbeef01234567",
 *    "display":{"title":"Transfer $50 to Alice","risk":"high"}}
 *
 * Output on success:
 *   {"status":"ok","matched_id":1,"score":188,
 *    "sensor_serial":"deadbeef...","sig":"base64...",
 *    "pubkey":"base64..."}
 *
 * Output on error:
 *   {"status":"err","code":2,"msg":"no match"}
 *
 */

>>>>>>> upstream/main
#include <Arduino.h>

#include <mbedtls/base64.h>
#include <mbedtls/bignum.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/md.h>
#include <mbedtls/sha256.h>

<<<<<<< HEAD
namespace {
=======
// ── Fingerprint timeout ────────────────────────────────────────────────────
static const uint32_t AUTH_TIMEOUT_MS = 20000;  // 20 s
>>>>>>> upstream/main

constexpr char kProtocolVersion[] = "0.3";
constexpr uint32_t kSerialBaud = 115200;
constexpr uint16_t kMatchedId = 1;
constexpr uint16_t kMatchScore = 188;
constexpr uint8_t kEnrolledCount = 3;
constexpr uint8_t kSensorSerial[32] = {
    0xA3, 0xB4, 0xC5, 0xD6, 0xE7, 0xF8, 0x10, 0x21,
    0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9,
    0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F, 0x11, 0x22,
    0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
};
constexpr uint8_t kPrivateKey[32] = {
    0x0A, 0x9E, 0x8A, 0x14, 0xD7, 0xC0, 0x96, 0xB4,
    0x53, 0x41, 0x17, 0x01, 0x62, 0x50, 0xF7, 0x76,
    0x05, 0x0C, 0x3D, 0x0B, 0xA1, 0xB1, 0x30, 0x6C,
    0x1C, 0x6B, 0xE1, 0xB8, 0x8E, 0x47, 0xEB, 0x02,
};
constexpr uint8_t kPublicKey[64] = {
    0x14, 0x57, 0x24, 0x7F, 0xFA, 0xC5, 0xBA, 0x50,
    0x92, 0x74, 0x32, 0x3A, 0x67, 0x81, 0x6C, 0xA6,
    0x1D, 0xBB, 0xEC, 0x30, 0x7E, 0x92, 0x62, 0x77,
    0x34, 0xD7, 0xB6, 0x01, 0x55, 0xEA, 0x4F, 0x8E,
    0x44, 0xC5, 0x6D, 0x30, 0x06, 0x19, 0x16, 0x61,
    0x63, 0x11, 0x32, 0x67, 0x9A, 0x37, 0xA6, 0x73,
    0xCD, 0x70, 0xA9, 0xC5, 0x69, 0x22, 0x9C, 0x3A,
    0x44, 0xE1, 0xCC, 0x19, 0x84, 0xA7, 0x57, 0xBF,
};
constexpr char kDeviceDid[] =
    "did:key:z81eMDXfXd8oa9zX6gd2tusvHav22R4gPtrEVWkh9ay9RKPaHx2kUdRXxzvB8UguZTeYPPw3Pxd3MeZZAXhB84oQNHL";

<<<<<<< HEAD
String serialBuffer;
String deviceState = "idle";
bool cancelRequested = false;

String bytesToHex(const uint8_t *data, size_t len) {
  static const char hex[] = "0123456789abcdef";
  String out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out += hex[(data[i] >> 4) & 0x0F];
    out += hex[data[i] & 0x0F];
  }
  return out;
=======
// ── Auto-initialization settings ──────────────────────────────────────────
static const int MIN_REQUIRED_FINGERPRINTS = 1;  // At least 1 fingerprint needed
static const int MAX_ENROLLMENT_ATTEMPTS = 3;    // Max retries per enrollment

// ── Module instances ───────────────────────────────────────────────────────
static JM101         sensor(Serial2);
static SecureEnclave se;

// ── Device state ────────────────────────────────────────────────────────────
static char device_did[HL_DID_MAX_LEN] = {0};  // Cached did:key for responses

// ── State ──────────────────────────────────────────────────────────────────
enum class State {
    INITIALIZING,    // First boot: need to enroll fingerprints
    IDLE,           // Ready for auth commands
    AUTHORIZING,    // Processing auth request
    ENROLLING       // Fingerprint enrollment in progress
};
static State state = State::INITIALIZING;

// ── Internal helpers ───────────────────────────────────────────────────────

// Hex-decode a lowercase hex string into bytes. Returns true on success.
static bool hexDecode(const char* hex, uint8_t* out, size_t expected_len) {
    size_t slen = strlen(hex);
    if (slen != expected_len * 2) return false;
    for (size_t i = 0; i < expected_len; i++) {
        char hi = hex[i * 2];
        char lo = hex[i * 2 + 1];
        auto nibble = [](char c) -> int8_t {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int8_t h = nibble(hi), l = nibble(lo);
        if (h < 0 || l < 0) return false;
        out[i] = (uint8_t)((h << 4) | l);
    }
    return true;
>>>>>>> upstream/main
}

bool hexToBytes(const String &hex, uint8_t *out, size_t expectedLen) {
  if (hex.length() != expectedLen * 2) {
    return false;
  }
  auto decodeNibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  for (size_t i = 0; i < expectedLen; ++i) {
    int hi = decodeNibble(hex[i * 2]);
    int lo = decodeNibble(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    out[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

String b64Encode(const uint8_t *data, size_t len) {
  unsigned char out[128];
  size_t olen = 0;
  int rc = mbedtls_base64_encode(out, sizeof(out), &olen, data, len);
  if (rc != 0) {
    return "";
  }
  if (olen < sizeof(out)) {
    out[olen] = '\0';
  }
  return String(reinterpret_cast<const char *>(out)).substring(0, olen);
}

bool extractJsonString(const String &json, const char *key, String *out) {
  String token = "\"" + String(key) + "\"";
  int keyPos = json.indexOf(token);
  if (keyPos < 0) {
    return false;
  }
  int colonPos = json.indexOf(':', keyPos + token.length());
  if (colonPos < 0) {
    return false;
  }
  int firstQuote = json.indexOf('"', colonPos + 1);
  if (firstQuote < 0) {
    return false;
  }
  int secondQuote = firstQuote + 1;
  while (secondQuote < static_cast<int>(json.length())) {
    if (json[secondQuote] == '"' && json[secondQuote - 1] != '\\') {
      break;
    }
    ++secondQuote;
  }
  if (secondQuote >= static_cast<int>(json.length())) {
    return false;
  }
  *out = json.substring(firstQuote + 1, secondQuote);
  return true;
}

bool computeSignedHash(const uint8_t *hDoc, const uint8_t *nonce, uint8_t *outHash) {
  uint8_t payload[76];
  payload[0] = static_cast<uint8_t>((kMatchedId >> 8) & 0xFF);
  payload[1] = static_cast<uint8_t>(kMatchedId & 0xFF);
  payload[2] = static_cast<uint8_t>((kMatchScore >> 8) & 0xFF);
  payload[3] = static_cast<uint8_t>(kMatchScore & 0xFF);
  memcpy(payload + 4, kSensorSerial, 32);
  memcpy(payload + 36, nonce, 8);
  memcpy(payload + 44, hDoc, 32);
  return mbedtls_sha256_ret(payload, sizeof(payload), outHash, 0) == 0;
}

bool signDigest(const uint8_t *digest, uint8_t *signatureOut) {
  mbedtls_ecdsa_context ctx;
  mbedtls_mpi r;
  mbedtls_mpi s;
  mbedtls_ecdsa_init(&ctx);
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);

  bool ok = false;
  if (mbedtls_ecp_group_load(&ctx.grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
    goto cleanup;
  }
  if (mbedtls_mpi_read_binary(&ctx.d, kPrivateKey, sizeof(kPrivateKey)) != 0) {
    goto cleanup;
  }
  if (mbedtls_mpi_read_binary(&ctx.Q.X, kPublicKey, 32) != 0) {
    goto cleanup;
  }
  if (mbedtls_mpi_read_binary(&ctx.Q.Y, kPublicKey + 32, 32) != 0) {
    goto cleanup;
  }
  if (mbedtls_mpi_lset(&ctx.Q.Z, 1) != 0) {
    goto cleanup;
  }
  if (mbedtls_ecdsa_sign_det(&ctx.grp, &r, &s, &ctx.d, digest, 32, MBEDTLS_MD_SHA256) != 0) {
    goto cleanup;
  }
  if (mbedtls_mpi_write_binary(&r, signatureOut, 32) != 0) {
    goto cleanup;
  }
  if (mbedtls_mpi_write_binary(&s, signatureOut + 32, 32) != 0) {
    goto cleanup;
  }
  ok = true;

cleanup:
  mbedtls_mpi_free(&s);
  mbedtls_mpi_free(&r);
  mbedtls_ecdsa_free(&ctx);
  return ok;
}

void emitReady() {
  Serial.printf(
      "{\"event\":\"ready\",\"protocol\":\"%s\",\"device_did\":\"%s\"}\n",
      kProtocolVersion, kDeviceDid);
}

<<<<<<< HEAD
void emitError(int code, const char *msg) {
  Serial.printf("{\"status\":\"err\",\"code\":%d,\"msg\":\"%s\"}\n", code, msg);
=======
// ── Send status notification ──────────────────────────────────────────────
static void sendStatus(const char* event, const char* message) {
    JsonDocument doc;
    doc["event"] = event;
    doc["message"] = message;
    doc["protocol"] = PROTOCOL_VERSION;
    serializeJson(doc, Serial);
    Serial.println();
}

// ── Hardware diagnostic test ──────────────────────────────────────────────
static void runDiagnostics() {
    Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    Serial.println("[HumanLink] HARDWARE DIAGNOSTICS");
    Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

    // Test JM-101
    Serial.println();
    Serial.println("1. Testing JM-101 Fingerprint Sensor:");
    Serial.printf("   Pins: RX=GPIO%d, TX=GPIO%d\\n", JM101_RX_PIN, JM101_TX_PIN);
    bool jm101_ok = sensor.begin();
    if (jm101_ok) {
        int templates = sensor.validTemplateCount();
        Serial.printf("   ✓ JM-101 responding, %d templates enrolled\\n", templates);
    } else {
        Serial.println("   ✗ JM-101 not responding");
    }

    Serial.println();
    Serial.println("2. Testing ATECC608A Secure Element:");
    Serial.println("   Pins: SDA=GPIO21, SCL=GPIO22");

    // Reinitialize to get fresh status
    bool atecc_ok = se.begin();
    if (atecc_ok) {
        Serial.printf("   ✓ ATECC608A responding, provisioned=%s, locked=%s\\n",
                     se.isProvisioned() ? "true" : "false",
                     se.isLocked() ? "true" : "false");
    } else {
        Serial.println("   ✗ ATECC608A not responding");
    }

    Serial.println();
    Serial.println("3. Overall Status:");
    if (jm101_ok && atecc_ok) {
        Serial.println("   ✓ All hardware components detected");
        Serial.println("   Ready for initialization");
    } else {
        Serial.println("   ✗ Hardware issues detected");
        Serial.println("   Please check connections and power supply");
    }

    Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
}

// ── Auto-initialization flow ──────────────────────────────────────────────
static bool runAutoInitialization() {
    Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    Serial.println("[HumanLink] FIRST BOOT DETECTED");
    Serial.println("[HumanLink] Starting auto-initialization...");
    Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

    // Check if ATECC608A needs provisioning
    if (!se.isProvisioned() || !se.isLocked()) {
        Serial.println("[HumanLink] ATECC608A needs provisioning...");
        sendStatus("initializing", "Configuring secure element...");

        if (!se.begin()) {
            Serial.println("[HumanLink] ERROR: ATECC608A initialization failed");
            sendStatus("init_error", "Secure element initialization failed");
            return false;
        }
        Serial.println("[HumanLink] ATECC608A provisioned successfully");
    }

    // Check if fingerprints need enrollment
    int enrolled = sensor.validTemplateCount();
    if (enrolled < MIN_REQUIRED_FINGERPRINTS) {
        Serial.printf("[HumanLink] Need to enroll %d fingerprint(s)\n", MIN_REQUIRED_FINGERPRINTS - enrolled);
        sendStatus("enrolling", "Please enroll your fingerprints");

        for (int slot = 1; slot <= MIN_REQUIRED_FINGERPRINTS; slot++) {
            Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
            Serial.printf("[HumanLink] Enrolling fingerprint %d/%d\n", slot, MIN_REQUIRED_FINGERPRINTS);
            Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

            char msg[64];
            snprintf(msg, sizeof(msg), "Enrolling fingerprint %d/%d", slot, MIN_REQUIRED_FINGERPRINTS);
            sendStatus("enrolling", msg);

            int attempts = 0;
            while (attempts < MAX_ENROLLMENT_ATTEMPTS) {
                int r = sensor.enrollFingerprint(slot, 30000);
                if (r == HL_OK) {
                    Serial.printf("[HumanLink] Fingerprint %d enrolled successfully\n", slot);
                    break;
                } else if (r == HL_ERR_TIMEOUT) {
                    Serial.println("[HumanLink] Enrollment timeout, trying again...");
                    attempts++;
                } else {
                    Serial.printf("[HumanLink] Enrollment failed (error %d), trying again...\n", r);
                    attempts++;
                }

                if (attempts >= MAX_ENROLLMENT_ATTEMPTS) {
                    Serial.printf("[HumanLink] Failed to enroll fingerprint %d after %d attempts\n", slot, MAX_ENROLLMENT_ATTEMPTS);
                    sendStatus("init_error", "Fingerprint enrollment failed");
                    return false;
                }
            }
        }
    }

    Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    Serial.println("[HumanLink] INITIALIZATION COMPLETE");
    Serial.printf("[HumanLink] Device ready with %d enrolled fingerprint(s)\n", sensor.validTemplateCount());
    Serial.println("[HumanLink] You can now use authentication commands");
    Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

    sendStatus("ready", "Device initialization complete");
    return true;
}

// ── Core authorization flow ────────────────────────────────────────────────
static void runAuth(const uint8_t h_doc[HL_H_DOC_LEN], const uint8_t nonce[HL_NONCE_LEN],
                    const HL_DisplayInfo& display) {
    // 1. Show action to user
    Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    Serial.printf("[HumanLink] Action : %s\n", display.title);
    Serial.printf("[HumanLink] Risk   : %s\n", display.risk);
    Serial.println("[HumanLink] Place finger on sensor to authorize...");
    Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

    // 2. Fetch sensor serial (before fingerprint — independent operation)
    uint8_t sensor_sn[HL_SENSOR_SERIAL_LEN] = {};
    int r = sensor.getChipSN(sensor_sn);
    if (r != HL_OK) {
        sendError(HL_ERR_SENSOR, "sensor serial read failed");
        return;
    }

    // 3. Check templates registered
    int tmpl_count = sensor.validTemplateCount();
    if (tmpl_count == 0) {
        sendError(HL_ERR_NOT_ENROLLED, "no fingerprint templates enrolled");
        return;
    }

    // 4. Fingerprint authentication
    uint16_t matched_id = 0, score = 0;
    r = sensor.autoIdentify(AUTH_TIMEOUT_MS, matched_id, score);
    if (r == HL_ERR_TIMEOUT) {
        sendError(HL_ERR_TIMEOUT, "fingerprint timeout");
        return;
    }
    if (r == HL_ERR_NO_MATCH) {
        sendError(HL_ERR_NO_MATCH, "fingerprint no match");
        return;
    }
    if (r != HL_OK) {
        sendError(HL_ERR_SENSOR, "fingerprint sensor error");
        return;
    }
    Serial.printf("[HumanLink] Fingerprint matched: slot=%u score=%u\n", matched_id, score);

    // 5. Build signedHash = SHA-256(matched_id_BE(2) ‖ score_BE(2) ‖ sensor_sn(32) ‖ nonce(8) ‖ h_doc(32))
    // Nonce is included for replay protection and challenge binding
    uint8_t payload_buf[2 + 2 + HL_SENSOR_SERIAL_LEN + HL_NONCE_LEN + HL_H_DOC_LEN];
    payload_buf[0] = (uint8_t)(matched_id >> 8);
    payload_buf[1] = (uint8_t)(matched_id & 0xFF);
    payload_buf[2] = (uint8_t)(score >> 8);
    payload_buf[3] = (uint8_t)(score & 0xFF);
    memcpy(payload_buf + 4,                              sensor_sn, HL_SENSOR_SERIAL_LEN);
    memcpy(payload_buf + 4 + HL_SENSOR_SERIAL_LEN,      nonce,     HL_NONCE_LEN);
    memcpy(payload_buf + 4 + HL_SENSOR_SERIAL_LEN + HL_NONCE_LEN, h_doc, HL_H_DOC_LEN);

    uint8_t signed_hash[32];
    sha256(payload_buf, sizeof(payload_buf), signed_hash);

    // 6. ATECC608A sign
    uint8_t sig[HL_SIG_LEN]    = {};
    uint8_t pubkey[HL_PUBKEY_LEN] = {};

    r = se.sign(signed_hash, sig);
    if (r != HL_OK) {
        sendError(r, "signing failed");
        return;
    }
    r = se.getPublicKey(pubkey);
    if (r != HL_OK) {
        sendError(r, "pubkey read failed");
        return;
    }

    // 7. Encode and emit JSON response
    char sn_hex[HL_SENSOR_SERIAL_LEN * 2 + 1];
    hexEncode(sensor_sn, HL_SENSOR_SERIAL_LEN, sn_hex);

    char nonce_hex[HL_NONCE_LEN * 2 + 1];
    hexEncode(nonce, HL_NONCE_LEN, nonce_hex);

    char sig_b64[HL_SIG_LEN * 2 + 4];       // upper bound for base64
    base64Encode(sig, HL_SIG_LEN, sig_b64);

    char pubkey_b64[HL_PUBKEY_LEN * 2 + 4];
    base64Encode(pubkey, HL_PUBKEY_LEN, pubkey_b64);

    char hash_hex[32 * 2 + 1];
    hexEncode(signed_hash, 32, hash_hex);

    JsonDocument doc;
    doc["status"]         = "ok";
    doc["protocol"]       = PROTOCOL_VERSION;
    doc["matched_id"]     = matched_id;
    doc["score"]          = score;
    doc["sensor_serial"]  = sn_hex;
    doc["nonce"]          = nonce_hex;        // Echo nonce for replay protection
    doc["signed_hash"]    = hash_hex;         // Let PC SDK verify SHA-256 rebuild
    doc["sig"]            = sig_b64;
    doc["pubkey"]         = pubkey_b64;

    serializeJson(doc, Serial);
    Serial.println();

    Serial.println("[HumanLink] Authorization complete.");
>>>>>>> upstream/main
}

void handleStatus() {
  Serial.printf(
      "{\"status\":\"ok\",\"state\":\"%s\",\"provisioned\":true,\"enrolled\":%u,"
      "\"protocol\":\"%s\",\"device_did\":\"%s\"}\n",
      deviceState.c_str(), kEnrolledCount, kProtocolVersion, kDeviceDid);
}

void handleGetDid() {
  String pubkeyB64 = b64Encode(kPublicKey, sizeof(kPublicKey));
  Serial.printf(
      "{\"status\":\"ok\",\"device_did\":\"%s\",\"protocol\":\"%s\",\"pubkey\":\"%s\"}\n",
      kDeviceDid, kProtocolVersion, pubkeyB64.c_str());
}

void handleCancel() {
  cancelRequested = true;
  deviceState = "idle";
  Serial.println("{\"status\":\"ok\",\"msg\":\"cancelled\"}");
}

void handleAuth(const String &json) {
  String hDocHex;
  String nonceHex;
  if (!extractJsonString(json, "h_doc", &hDocHex) || !extractJsonString(json, "nonce", &nonceHex)) {
    emitError(5, "missing h_doc or nonce");
    return;
  }

  uint8_t hDoc[32];
  uint8_t nonce[8];
  if (!hexToBytes(hDocHex, hDoc, sizeof(hDoc)) || !hexToBytes(nonceHex, nonce, sizeof(nonce))) {
    emitError(5, "bad hex input");
    return;
  }

  cancelRequested = false;
  deviceState = "authenticating";
  delay(150);
  if (cancelRequested) {
    handleCancel();
    return;
  }

  uint8_t signedHash[32];
  uint8_t signature[64];
  if (!computeSignedHash(hDoc, nonce, signedHash)) {
    deviceState = "idle";
    emitError(4, "sha256 failed");
    return;
  }
  if (!signDigest(signedHash, signature)) {
    deviceState = "idle";
    emitError(7, "sign failed");
    return;
  }

  String sigB64 = b64Encode(signature, sizeof(signature));
  String pubkeyB64 = b64Encode(kPublicKey, sizeof(kPublicKey));
  deviceState = "idle";
  Serial.printf(
      "{\"status\":\"ok\",\"protocol\":\"%s\",\"matched_id\":%u,\"score\":%u,"
      "\"sensor_serial\":\"%s\",\"nonce\":\"%s\",\"signed_hash\":\"%s\","
      "\"sig\":\"%s\",\"pubkey\":\"%s\"}\n",
      kProtocolVersion,
      kMatchedId,
      kMatchScore,
      bytesToHex(kSensorSerial, sizeof(kSensorSerial)).c_str(),
      nonceHex.c_str(),
      bytesToHex(signedHash, sizeof(signedHash)).c_str(),
      sigB64.c_str(),
      pubkeyB64.c_str());
}

void handleLine(const String &line) {
  String cmd;
  if (!extractJsonString(line, "cmd", &cmd)) {
    emitError(5, "missing cmd");
    return;
  }

  if (cmd == "status") {
    handleStatus();
    return;
  }
  if (cmd == "getDID") {
    handleGetDid();
    return;
  }
  if (cmd == "cancel") {
    handleCancel();
    return;
  }
  if (cmd == "auth") {
    handleAuth(line);
    return;
  }
  emitError(5, "unknown command");
}

}  // namespace

void setup() {
<<<<<<< HEAD
  Serial.begin(kSerialBaud);
  delay(200);
  emitReady();
=======
    Serial.begin(115200);
    while (!Serial) delay(10);

    Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    Serial.printf("[HumanLink] Firmware v%s starting\n", PROTOCOL_VERSION);
    Serial.println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

    // Init JM-101 on Serial2
    Serial.println("[HumanLink] Initializing JM-101 fingerprint sensor...");
    Serial.printf("[HumanLink] JM-101 pins: RX=GPIO%d, TX=GPIO%d\n", JM101_RX_PIN, JM101_TX_PIN);
    Serial2.begin(57600, SERIAL_8N2, JM101_RX_PIN, JM101_TX_PIN);
    if (!sensor.begin()) {
        Serial.println("[HumanLink] ERROR: JM-101 sensor init failed");
        Serial.println("[HumanLink] Please check:");
        Serial.println("[HumanLink]   - JM-101 power supply (3.3V or 5V)");
        Serial.println("[HumanLink]   - UART connections: RX->GPIO16, TX->GPIO17");
        Serial.println("[HumanLink]   - Ground connection");
        // Continue — will report per-auth
    } else {
        Serial.println("[HumanLink] JM-101 sensor connected successfully");
    }

    // Init ATECC608A
    Serial.println("[HumanLink] Initializing ATECC608A secure element...");
    Serial.println("[HumanLink] I2C pins: SDA=GPIO21, SCL=GPIO22");
    if (!se.begin()) {
        Serial.println("[HumanLink] ERROR: ATECC608A secure element init failed");
        Serial.println("[HumanLink] Please check:");
        Serial.println("[HumanLink]   - ATECC608A power supply (3.3V)");
        Serial.println("[HumanLink]   - I2C connections: SDA->GPIO21, SCL->GPIO22");
        Serial.println("[HumanLink]   - I2C pull-up resistors (4.7kΩ)");
        Serial.println("[HumanLink]   - Ground connection");
        // Continue — will report per-auth
    } else {
        Serial.println("[HumanLink] ATECC608A connected successfully");
    }

    // Check if auto-initialization is needed
    bool needs_init = false;
    if (!se.isProvisioned() || !se.isLocked()) {
        needs_init = true;
    } else if (sensor.validTemplateCount() < MIN_REQUIRED_FINGERPRINTS) {
        needs_init = true;
    }

    if (needs_init) {
        if (runAutoInitialization()) {
            state = State::IDLE;
        } else {
            Serial.println("[HumanLink] Initialization failed, device not ready");
            // Stay in INITIALIZING state to allow retry
            return;  // Exit setup, will retry in loop
        }
    } else {
        Serial.println("[HumanLink] Device already initialized");
        state = State::IDLE;
    }

    // Derive device DID from public key
    uint8_t pubkey[HL_PUBKEY_LEN];
    if (se.getPublicKey(pubkey) == HL_OK) {
        deriveDID(pubkey, device_did);
        Serial.printf("[HumanLink] Device DID: %s\n", device_did);
    } else {
        Serial.println("[HumanLink] WARNING: Could not derive device DID");
        strncpy(device_did, "did:key:unknown", sizeof(device_did) - 1);
    }

    // Emit device ready signal (PC SDK polls this)
    if (state == State::IDLE) {
        JsonDocument ready;
        ready["event"]       = "ready";
        ready["protocol"]    = PROTOCOL_VERSION;
        ready["device_did"]  = device_did;  // Auto-export DID for on-chain registration
        ready["enrolled"]    = sensor.validTemplateCount();
        serializeJson(ready, Serial);
        Serial.println();
    } else {
        JsonDocument init_needed;
        init_needed["event"]    = "init_required";
        init_needed["protocol"] = PROTOCOL_VERSION;
        init_needed["message"]  = "Device requires initialization - use 'init' command";
        serializeJson(init_needed, Serial);
        Serial.println();
    }
>>>>>>> upstream/main
}

void loop() {
<<<<<<< HEAD
  while (Serial.available() > 0) {
    char ch = static_cast<char>(Serial.read());
    if (ch == '\n') {
      String line = serialBuffer;
      serialBuffer = "";
      line.trim();
      if (line.length() > 0) {
        handleLine(line);
      }
    } else if (ch != '\r') {
      serialBuffer += ch;
=======
    // Accumulate incoming bytes until newline
    while (Serial.available()) {
        char c = Serial.read();
        if (c == '\n' || c == '\r') {
            if (line_len == 0) continue;
            line_buf[line_len] = '\0';

            // Parse JSON command
            JsonDocument cmd;
            DeserializationError err = deserializeJson(cmd, line_buf, line_len);
            line_len = 0;

            if (err) {
                sendError(HL_ERR_BAD_INPUT, "json parse error");
                continue;
            }

            const char* cmd_str = cmd["cmd"];
            if (!cmd_str) {
                sendError(HL_ERR_BAD_INPUT, "missing cmd field");
                continue;
            }

            // ── "auth" command ─────────────────────────────────────────────
            if (strcmp(cmd_str, "auth") == 0) {
                if (state == State::INITIALIZING) {
                    sendError(HL_ERR_BAD_INPUT, "device not ready, initialization required");
                    continue;
                }
                if (state == State::AUTHORIZING) {
                    sendError(HL_ERR_BAD_INPUT, "auth already in progress");
                    continue;
                }
                if (state == State::ENROLLING) {
                    sendError(HL_ERR_BAD_INPUT, "enrollment in progress");
                    continue;
                }

                const char* h_doc_hex = cmd["h_doc"];
                if (!h_doc_hex) {
                    sendError(HL_ERR_BAD_INPUT, "missing h_doc");
                    continue;
                }

                uint8_t h_doc[HL_H_DOC_LEN];
                if (!hexDecode(h_doc_hex, h_doc, HL_H_DOC_LEN)) {
                    sendError(HL_ERR_BAD_INPUT, "h_doc must be 64 hex chars (32 bytes)");
                    continue;
                }

                const char* nonce_hex = cmd["nonce"];
                if (!nonce_hex) {
                    sendError(HL_ERR_BAD_INPUT, "missing nonce");
                    continue;
                }

                uint8_t nonce[HL_NONCE_LEN];
                if (!hexDecode(nonce_hex, nonce, HL_NONCE_LEN)) {
                    sendError(HL_ERR_BAD_INPUT, "nonce must be 16 hex chars (8 bytes)");
                    continue;
                }

                HL_DisplayInfo display = {};
                const char* title = cmd["display"]["title"] | "Unknown action";
                const char* risk  = cmd["display"]["risk"]  | "unknown";
                strncpy(display.title, title, sizeof(display.title) - 1);
                strncpy(display.risk,  risk,  sizeof(display.risk)  - 1);

                state = State::AUTHORIZING;
                runAuth(h_doc, nonce, display);
                state = State::IDLE;

            // ── "status" command ───────────────────────────────────────────
            } else if (strcmp(cmd_str, "status") == 0) {
                JsonDocument resp;
                resp["status"]       = "ok";
                const char* state_str = "unknown";
                switch (state) {
                    case State::INITIALIZING: state_str = "initializing"; break;
                    case State::IDLE:         state_str = "idle"; break;
                    case State::AUTHORIZING:  state_str = "authorizing"; break;
                    case State::ENROLLING:    state_str = "enrolling"; break;
                }
                resp["state"]        = state_str;
                resp["provisioned"]  = se.isProvisioned();
                resp["enrolled"]     = sensor.validTemplateCount();
                resp["protocol"]     = PROTOCOL_VERSION;
                resp["device_did"]   = device_did;  // For SDK to query DID
                resp["needs_init"]   = (state == State::INITIALIZING);
                serializeJson(resp, Serial);
                Serial.println();

            // ── "getDID" command ───────────────────────────────────────────
            } else if (strcmp(cmd_str, "getDID") == 0) {
                JsonDocument resp;
                resp["status"]     = "ok";
                resp["device_did"] = device_did;
                resp["protocol"]   = PROTOCOL_VERSION;
                serializeJson(resp, Serial);
                Serial.println();

            // ── "cancel" command ───────────────────────────────────────────
            } else if (strcmp(cmd_str, "cancel") == 0) {
                sensor.cancel();
                if (state == State::AUTHORIZING || state == State::ENROLLING) {
                    state = State::IDLE;
                }
                JsonDocument resp;
                resp["status"] = "ok";
                resp["msg"]    = "cancelled";
                serializeJson(resp, Serial);
                Serial.println();

            // ── "init" command ─────────────────────────────────────────────
            } else if (strcmp(cmd_str, "init") == 0) {
                if (state != State::IDLE && state != State::INITIALIZING) {
                    sendError(HL_ERR_BAD_INPUT, "cannot init while busy");
                    continue;
                }

                Serial.println("[HumanLink] Manual initialization requested");
                state = State::INITIALIZING;
                if (runAutoInitialization()) {
                    state = State::IDLE;
                    JsonDocument resp;
                    resp["status"] = "ok";
                    resp["msg"] = "initialization complete";
                    serializeJson(resp, Serial);
                    Serial.println();
                } else {
                    JsonDocument resp;
                    resp["status"] = "err";
                    resp["code"] = HL_ERR_SENSOR;
                    resp["msg"] = "initialization failed";
                    serializeJson(resp, Serial);
                    Serial.println();
                }

            // ── "diag" command ─────────────────────────────────────────────
            } else if (strcmp(cmd_str, "diag") == 0) {
                runDiagnostics();
                JsonDocument resp;
                resp["status"] = "ok";
                resp["msg"] = "diagnostics complete";
                serializeJson(resp, Serial);
                Serial.println();

            } else {
                sendError(HL_ERR_BAD_INPUT, "unknown cmd");
            }

        } else {
            if (line_len < (int)sizeof(line_buf) - 1) {
                line_buf[line_len++] = c;
            }
        }
>>>>>>> upstream/main
    }
  }
}
