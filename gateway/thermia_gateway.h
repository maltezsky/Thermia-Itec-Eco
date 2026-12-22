#pragma once
// Thermia iTec Eco - local online-gateway (slave 0x0F) responder for ESPHome.
//
// Replaces the Thermia Online/Connect module locally (no cloud). Behaviour is copied from a
// genuine Thermia Connect gateway on an iTec Eco 5 (piotr-romanowski/thermia-bus-sniffer,
// captures/itec_eco5_gateway_20260926.log) and from piotr-romanowski/thermia-itec-docs
// PROTOCOL.md (6 session, 7 mailbox, 9 write whitelist, 14 frame layouts; CM930 2.3-2.4).
// Handshake = XXTEA (fclauson/Thermia-ATEC-ESP-emulator-of-DCOM, MIT); this implementation
// reproduced 5 genuine Eco 5 gateway answers byte for byte (2026-12-21).
//
// Safety:
//  - Silent unless the "Gateway Emulation" switch is ON.
//  - Latches silent (FOREIGN) the moment any 0x0F reply is heard that we did not send
//    (our transceiver does not echo our own TX: DE and /RE share GPIO21).
//  - Never ACKs a page before the handshake answer (or before joining a live session).
//  - Writes only whitelisted registers within narrow ranges, only when "Gateway Writes
//    Allowed" is ON, one at a time, read-before-write, confirmed by the controller's republish.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <vector>
#include "esphome/core/log.h"

namespace esphome {
namespace tgw {

static const char *const TAG = "thermia_gw";
static const uint8_t GW_ADDR = 0x0F;
static const uint16_t MAILBOX_START = 0x0708;
static const uint32_t WRITE_TIMEOUT_MS = 20000;
static const uint32_t REFRESH_TIMEOUT_MS = 10000;
static const uint32_t READ_ALL_PERIOD_MS = 5UL * 60UL * 1000UL;
static const uint32_t ALARM_POLL_PERIOD_MS = 60UL * 1000UL;
static const uint32_t SESSION_LIVE_MS = 30000;  // mailbox is polled every ~4.2 s

// Bootstrap page list; index = mailbox request bit (PROTOCOL 14.2).
static const uint16_t PAGES[31] = {0x03E8, 0x03FC, 0x0410, 0x042E, 0x0442, 0x0456, 0x046A, 0x047E,
                                   0x0492, 0x04A6, 0x04BA, 0x04D8, 0x04F6, 0x050A, 0x051E, 0x0532,
                                   0x0546, 0x055A, 0x057B, 0x059C, 0x05BD, 0x05DE, 0x05FF, 0x0620,
                                   0x0641, 0x0662, 0x0683, 0x06A4, 0x06C5, 0x06EA, 0x06F1};

struct WriteRule {
  uint16_t addr;
  uint16_t low;
  uint16_t high;
  const char *name;
};
// Only registers confirmed on Eco hardware (PROTOCOL 9, level "conf").
static const WriteRule WHITELIST[] = {
    {0x042E, 0, 1, "hot water enabled (1070)"},
    {0x0442, 0, 1, "cooling on (1090)"},           // reg 1090
    {0x0443, 10, 28, "cooling target temp (1091)"},  // reg 1091, narrow range
};

// Calendar "empty slot" record (PROTOCOL 12): mode 0, zero times, 31/12 sentinels, weekday 0.
static const std::vector<uint16_t> EMPTY_RECORD = {0, 0, 0, 31, 12, 0, 0, 0, 31, 12, 0, 0};

// 71 alarm bit names (registers 2143..2147), iTec Eco profile 2.3-2.4
// (col A, fallback col B) from fclauson Thermia-ATEC-ESP-emulator-of-DCOM alarm_bits.h.
struct AlarmBit { uint16_t reg; uint8_t bit; const char *name; };
static const AlarmBit ALARM_BITS[] = {
    {2143, 0, "motorprotection_compressor"},
    {2143, 1, "motorprotection_fan"},
    {2143, 2, "aux_heater"},
    {2143, 3, "heat_pressure"},
    {2143, 4, "low_pressure"},
    {2143, 5, "pressure_transducer"},
    {2143, 6, "high_pressure"},
    {2143, 7, "flow_switch"},
    {2143, 8, "max_temp_card"},
    {2143, 10, "condenser_pump"},
    {2143, 11, "system_pump"},
    {2143, 12, "circulation_pump"},
    {2143, 13, "outdoor_sensor"},
    {2143, 14, "tank_sensor"},
    {2143, 15, "supply_line_sensor"},
    {2144, 0, "system_supply_line_sensor"},
    {2144, 1, "return_line_sensor"},
    {2144, 2, "four_way_valve"},
    {2144, 3, "buffer_tank_sensor"},
    {2144, 4, "hgw_sensor"},
    {2144, 5, "tapwater_sensor"},
    {2144, 6, "tapwater_top_sensor"},
    {2144, 8, "brine_in_sensor"},
    {2144, 9, "condenser_in_sensor"},
    {2144, 10, "condenser_out_sensor"},
    {2144, 11, "ref_1_sensor"},
    {2144, 12, "low_return_line_1"},
    {2144, 13, "compressor_error"},
    {2144, 14, "outdoor_unit_error"},
    {2144, 15, "outdoor_unit_com_kit_error"},
    {2145, 0, "suction_temp_sensor"},
    {2145, 1, "room_sensor"},
    {2145, 2, "old_hub_card_version"},
    {2145, 3, "distribution_circuit_1_sensor"},
    {2145, 4, "distribution_circuit_2_sensor"},
    {2145, 5, "pool_sensor"},
    {2145, 6, "cooling_sensor"},
    {2145, 7, "outdoor_unit_not_supported"},
    {2145, 8, "indoor_hub_card_com_error"},
    {2145, 9, "com_kit_com_error"},
    {2145, 10, "expansion_card_com_error"},
    {2145, 11, "internet_gateway_com_error"},
    {2146, 0, "motorprotectio_compressor_sl"},
    {2146, 1, "motorprotectio_fan_sl"},
    {2146, 2, "aux_heater_sl"},
    {2146, 3, "heat_pressure_sl"},
    {2146, 4, "low_pressure_sl"},
    {2146, 5, "pressure_transducer_sl"},
    {2146, 6, "high_pressure_sl"},
    {2146, 7, "flow_switch_sl"},
    {2146, 8, "max_temp_card_sl"},
    {2146, 9, "condenser_pump_sl"},
    {2146, 10, "brine_pump_sl"},
    {2146, 11, "defrost_sensor_sl"},
    {2146, 12, "supply_line_sensor_sl"},
    {2146, 13, "return_line_sensor_sl"},
    {2147, 0, "high_return_line_sl"},
    {2147, 1, "hgw_sensor_sl"},
    {2147, 2, "brine_in_sensor_sl"},
    {2147, 3, "brine_out_sensor_sl"},
    {2147, 4, "ref1_sensor_sl"},
    {2147, 5, "ref2_sensor_sl"},
    {2147, 6, "low_return_line_1_sl"},
    {2147, 7, "low_return_line_2_sl"},
    {2147, 8, "low_evap_1_sl"},
    {2147, 9, "low_evap_2_sl"},
    {2147, 10, "suction_temp_sensor_sl"},
    {2147, 11, "discharge_pipe_sensor_sl"},
    {2147, 12, "com_hp_card_sl"},
    {2147, 13, "com_hub_card_sl"},
    {2147, 14, "com_exv_card_sl"},
};

inline uint16_t crc16(const uint8_t *data, size_t length) {
  uint16_t crc = 0xFFFF;
  for (size_t i = 0; i < length; i++) {
    crc ^= data[i];
    for (int bit = 0; bit < 8; bit++)
      crc = (crc & 1) ? uint16_t((crc >> 1) ^ 0xA001) : uint16_t(crc >> 1);
  }
  return crc;
}

inline bool crc_ok(const uint8_t *data, size_t length) {
  if (length < 4) return false;
  const uint16_t crc = crc16(data, length - 2);
  return data[length - 2] == uint8_t(crc & 0xFF) && data[length - 1] == uint8_t(crc >> 8);
}

inline uint16_t be16(const uint8_t *p) { return uint16_t((uint16_t(p[0]) << 8) | p[1]); }

inline int page_index(uint16_t start) {
  for (int i = 0; i < 31; i++)
    if (PAGES[i] == start) return i;
  return -1;
}

enum class WriteState : uint8_t { IDLE, REFRESHING, REQUESTED, PULLED };

class Gateway {
 public:
  using TxFunction = std::function<void(const uint8_t *, size_t)>;

  // Called from the UART debug sequence for every received chunk.
  void service(const std::vector<uint8_t> &bytes, uint32_t now, bool enabled, bool writes_allowed,
               const char *key_hex, TxFunction tx) {
    if (!this->initialised_) {
      this->tx_ = std::move(tx);
      this->set_key_hex_(key_hex);
      this->initialised_ = true;
    }
    this->set_enabled_(enabled);
    this->writes_allowed_ = writes_allowed;
    this->feed_(bytes.data(), bytes.size(), now);
    this->check_timeouts_(now);
  }

  // ---- commands from Home Assistant ----
  bool request_write(uint16_t address, uint16_t value, uint32_t now) {
    const WriteRule *rule = nullptr;
    for (const auto &r : WHITELIST)
      if (r.addr == address) rule = &r;
    if (rule == nullptr) return this->reject_("not whitelisted", address, value);
    if (value < rule->low || value > rule->high) return this->reject_("out of range", address, value);
    std::vector<std::pair<uint16_t, uint16_t>> items = {{address, value}};
    return this->start_write_(items, rule->name, now);
  }

  // DHW block schedule: calendar function F1 (page 0x055A), records 0 and 1 (words 0..23).
  // enable=false clears both to the empty record. A within-day window (start<stop) uses one
  // record; a window crossing midnight is split into start..23:59 and 00:01..stop (the
  // controller silently ignores any single record whose start>stop). weekday_mask bit0=Mon.
  bool request_dhw_block(bool enable, uint8_t start_hour, uint8_t start_min, uint8_t stop_hour,
                         uint8_t stop_min, uint8_t weekday_mask, uint32_t now) {
    if (start_hour > 23 || stop_hour > 23 || start_min > 59 || stop_min > 59)
      return this->reject_("time out of range", 0x055A, 0);
    std::vector<uint16_t> r0 = EMPTY_RECORD, r1 = EMPTY_RECORD;
    if (enable) {
      if (weekday_mask == 0) weekday_mask = 0x7F;
      const int start_total = start_hour * 60 + start_min;
      const int stop_total = stop_hour * 60 + stop_min;
      if (start_total < stop_total) {
        r0 = make_block_record_(start_min, start_hour, stop_min, stop_hour, weekday_mask);
      } else {
        // Crosses midnight: start..23:59 and 00:01..stop (iTec Eco User Guide p.19).
        r0 = make_block_record_(start_min, start_hour, 59, 23, weekday_mask);
        r1 = make_block_record_(1, 0, stop_min, stop_hour, weekday_mask);
      }
    }
    std::vector<std::pair<uint16_t, uint16_t>> items;
    for (uint16_t k = 0; k < 12; k++) items.push_back({uint16_t(0x055A + k), r0[k]});
    for (uint16_t k = 0; k < 12; k++) items.push_back({uint16_t(0x055A + 12 + k), r1[k]});
    return this->start_write_(items, enable ? "DHW block schedule on" : "DHW block schedule off", now);
  }

  // Set the controller clock: page 0x06EA, 7 words [sec, min, hour, day, month, year-2000,
  // weekday] with weekday 0=Monday (PROTOCOL 14.3). Pass a 4-digit year; 0=Sunday..6=Saturday
  // is converted from the caller's convention by the YAML before this call.
  bool request_set_clock(uint8_t sec, uint8_t min, uint8_t hour, uint8_t day, uint8_t month,
                         uint16_t year, uint32_t now) {
    if (sec > 59 || min > 59 || hour > 23 || day < 1 || day > 31 || month < 1 || month > 12 ||
        year < 2000 || year > 2255)
      return this->reject_("clock value out of range", 0x06EA, 0);
    // Weekday is derived from the date (Sakamoto) so no caller can get it wrong.
    // Sakamoto: 0=Sunday..6=Saturday; Thermia wants 0=Monday..6=Sunday.
    static const int t[] = {0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4};
    int y = year - (month < 3);
    const int sak = (y + y / 4 - y / 100 + y / 400 + t[month - 1] + day) % 7;
    const uint8_t weekday_mon0 = uint8_t((sak + 6) % 7);
    const uint16_t words[7] = {sec, min, hour, day, month, uint16_t(year - 2000), weekday_mon0};
    std::vector<std::pair<uint16_t, uint16_t>> items;
    for (uint16_t k = 0; k < 7; k++) items.push_back({uint16_t(0x06EA + k), words[k]});
    return this->start_write_(items, "set clock", now);
  }

  // Build a weekly calendar record (12 words): mode, start[min,hour,day,month,year-2000],
  // stop[min,hour,day,month,year-2000], weekday_mask. day/month are 31/12 sentinels (ignored
  // in weekly mode). min argument is the shared start-minute; stop uses stop_min below.
  static std::vector<uint16_t> make_block_record_(uint8_t start_min, uint8_t start_hour,
                                                  uint8_t stop_min, uint8_t stop_hour,
                                                  uint8_t weekday_mask) {
    return {1,          start_min, start_hour, 31, 12, 0,
            stop_min,   stop_hour, 31,         12, 0,  weekday_mask};
  }

  bool start_write_(const std::vector<std::pair<uint16_t, uint16_t>> &items, const char *label,
                    uint32_t now) {
    if (items.empty()) return false;
    const uint16_t address = items.front().first;
    if (!this->enabled_ || this->foreign_) return this->reject_("emulation off or foreign gateway", address, 0);
    if (!this->session_live_(now)) return this->reject_("no live session", address, 0);
    if (!this->writes_allowed_) return this->reject_("writes not allowed (switch off)", address, 0);
    if (this->write_state_ != WriteState::IDLE) return this->reject_("another write is running", address, 0);

    int index = -1;
    for (int i = 0; i < 31; i++) {
      auto it = this->pages_.find(PAGES[i]);
      if (it == this->pages_.end()) continue;
      bool all_in = true;
      for (const auto &item : items)
        if (!(item.first >= PAGES[i] && item.first < PAGES[i] + it->second.size())) all_in = false;
      if (all_in) index = i;
    }
    if (index < 0) return this->reject_("page image not received yet (or items span pages)", address, 0);

    this->write_page_ = PAGES[index];
    this->write_index_ = index;
    this->write_items_ = items;
    this->write_label_ = label;
    this->write_started_ms_ = now;
    // Read before write: the panel does not push its own edits of this page, so refresh it
    // first and only then stage our words into the fresh image.
    this->write_state_ = WriteState::REFRESHING;
    this->set_status_(std::string("refreshing page before write: ") + label);
    ESP_LOGI(TAG, "%s requested (%u word(s)): refreshing page %04X first", label,
             unsigned(items.size()), this->write_page_);
    return true;
  }

  void request_read_all(uint32_t now) {
    // READ_ALL = pages 03E8, 042E, 0442, 0546 (PROTOCOL 7.2)
    this->read_mask_ |= (1UL << 0) | (1UL << 3) | (1UL << 4) | (1UL << 16);
    this->read_started_ms_ = now;
    this->want_alarm_page_ = true;  // also refresh the active-alarm page 085F
  }

  void clear_foreign() {
    this->foreign_ = false;
    ESP_LOGW(TAG, "foreign-gateway lock cleared by hand");
  }

  // ---- state for Home Assistant ----
  bool has(uint16_t reg) const { return this->registers_.count(reg) != 0; }
  uint16_t get(uint16_t reg) const {
    auto it = this->registers_.find(reg);
    return it == this->registers_.end() ? 0 : it->second;
  }

  // Active alarms: decode the 085F bitfield (registers 2143..2147) into names.
  bool alarm_words_known() const { return this->has(2143); }
  bool any_alarm() const {
    for (uint16_t r = 2143; r <= 2147; r++)
      if (this->get(r) != 0) return true;
    return false;
  }
  std::string active_alarms() const {
    if (!this->alarm_words_known()) return "unknown";
    std::string out;
    for (const auto &a : ALARM_BITS) {
      if ((this->get(a.reg) >> a.bit) & 1) {
        if (!out.empty()) out += ", ";
        out += a.name;
        if (out.size() > 230) {
          out += " ...";
          break;
        }
      }
    }
    return out.empty() ? "none" : out;
  }
  // Pump alarm history: runtime page 0884 (registers 2180..2239), published by the controller in
  // its runtime cycle during a live session. 8 records of 7 words, newest first:
  // [word0, 0, minute, hour, day, month, year-2000] (thermia-itec-dcm-esphome docs/alarms.md,
  // checked against the display on an XT10). word0 is NOT the alarm type (same value seen for
  // different display texts), so it is shown only as a raw code. Returns "" for an empty slot,
  // "unknown" before the page has been received. index 0 = newest.
  std::string alarm_history_entry(int index) const {
    static const uint16_t HISTORY_START = 0x0884;
    if (index < 0 || index > 7) return "";
    const uint16_t base = uint16_t(HISTORY_START + 7 * index);
    if (!this->has(base) || !this->has(uint16_t(base + 6))) return "unknown";
    const uint16_t minute = this->get(base + 2), hour = this->get(base + 3), day = this->get(base + 4),
                   month = this->get(base + 5), year = this->get(base + 6);
    if (day == 0 || month == 0 || month > 12 || day > 31 || hour > 23 || minute > 59) return "";
    char buf[48];
    snprintf(buf, sizeof(buf), "%02u.%02u.%04u %02u:%02u (code %u)", unsigned(day), unsigned(month),
             unsigned(2000 + year), unsigned(hour), unsigned(minute), unsigned(this->get(base)));
    return std::string(buf);
  }
  int16_t get_signed(uint16_t reg) const { return int16_t(this->get(reg)); }

  std::string status(uint32_t now) const {
    if (!this->key_ok_) return "KEY MISSING";
    if (this->foreign_) return "FOREIGN GATEWAY - SILENT";
    if (!this->enabled_) return "OFF";
    if (this->session_live_(now)) return "SESSION LIVE";
    if (this->answered_) return "HANDSHAKE ANSWERED - WAITING FOR SESSION";
    return "WAITING FOR CHALLENGE (restart heat pump)";
  }
  const std::string &last_write_result() const { return this->last_write_result_; }
  bool session_live(uint32_t now) const { return this->session_live_(now); }
  uint32_t challenges_seen() const { return this->challenges_seen_; }
  uint32_t answers_sent() const { return this->answers_sent_; }
  uint32_t acks_sent() const { return this->acks_sent_; }
  uint32_t mailbox_polls() const { return this->mailbox_polls_; }

 protected:
  void set_key_hex_(const char *text) {
    uint32_t key[4];
    int count = 0;
    const char *p = text;
    while (p != nullptr && *p != 0 && count < 4) {
      while (*p == ' ' || *p == ',') p++;
      if (*p == 0) break;
      char *end = nullptr;
      const unsigned long word = strtoul(p, &end, 16);
      if (end == p) break;
      key[count++] = uint32_t(word);
      p = end;
    }
    if (count != 4) {
      ESP_LOGE(TAG, "gateway key invalid: need 4 hex words in secrets.yaml");
      return;
    }
    memcpy(this->key_, key, sizeof(key));
    this->key_ok_ = true;
  }

  void set_enabled_(bool enabled) {
    if (enabled == this->enabled_) return;
    this->enabled_ = enabled;
    if (!enabled) {
      this->answered_ = false;
      this->joined_ = false;
      this->finish_write_("cancelled: emulation switched off");
    }
    ESP_LOGW(TAG, "gateway emulation %s", enabled ? "ENABLED" : "DISABLED");
  }

  bool session_live_(uint32_t now) const {
    return (this->answered_ || this->joined_) && this->mailbox_polls_ > 0 &&
           (now - this->last_mailbox_ms_) < SESSION_LIVE_MS;
  }
  bool may_transmit_() const { return this->enabled_ && !this->foreign_ && this->key_ok_ && this->tx_; }
  bool approved_() const { return this->answered_ || this->joined_; }

  // ---- framing ----
  void feed_(const uint8_t *data, size_t length, uint32_t now) {
    if (!this->buffer_.empty() && (now - this->last_rx_ms_) > 150) this->buffer_.clear();
    this->last_rx_ms_ = now;
    this->buffer_.insert(this->buffer_.end(), data, data + length);
    if (this->buffer_.size() > 600) this->buffer_.erase(this->buffer_.begin(), this->buffer_.end() - 300);

    size_t i = 0;
    while (this->buffer_.size() - i >= 4) {
      size_t frame_length = 0;
      bool need_more = false;
      if (this->frame_at_(i, frame_length, need_more)) {
        this->handle_(&this->buffer_[i], frame_length, now);
        i += frame_length;
        continue;
      }
      if (need_more) {
        // Wait for more bytes unless a complete frame already starts further on.
        size_t next = 0;
        for (size_t j = i + 1; j + 4 <= this->buffer_.size(); j++) {
          size_t l = 0;
          bool m = false;
          if (this->frame_at_(j, l, m)) {
            next = j;
            break;
          }
        }
        if (next == 0) break;
        i = next;
        continue;
      }
      i++;
    }
    this->buffer_.erase(this->buffer_.begin(), this->buffer_.begin() + i);
  }

  bool frame_at_(size_t offset, size_t &length, bool &need_more) const {
    const uint8_t *p = &this->buffer_[offset];
    const size_t available = this->buffer_.size() - offset;
    need_more = false;
    size_t candidates[2];
    int count = 0;
    switch (p[1]) {
      case 0x03:
      case 0x04:
        candidates[count++] = 8;  // request
        if (available >= 3) candidates[count++] = 5 + size_t(p[2]);  // response
        else need_more = true;
        break;
      case 0x10:
        candidates[count++] = 8;  // ACK
        if (available >= 7) candidates[count++] = 9 + size_t(p[6]);  // publication
        else need_more = true;
        break;
      case 0x17:
        if (available >= 3) candidates[count++] = 5 + size_t(p[2]);  // response
        else need_more = true;
        if (available >= 11) candidates[count++] = 13 + size_t(p[10]);  // request
        else need_more = true;
        break;
      case 0x06:
        candidates[count++] = 8;
        break;
      default:
        return false;
    }
    for (int c = 0; c < count; c++) {
      if (candidates[c] > available) {
        need_more = true;
        continue;
      }
      if (crc_ok(p, candidates[c])) {
        length = candidates[c];
        return true;
      }
    }
    return false;
  }

  // ---- frame handling ----
  void handle_(const uint8_t *p, size_t length, uint32_t now) {
    if (p[0] != GW_ADDR) return;
    const uint8_t function = p[1];

    const bool is_reply = (function == 0x17 && length == 5 + size_t(p[2])) ||
                          (function == 0x10 && length == 8) ||
                          ((function == 0x03 || function == 0x04) && length == 5 + size_t(p[2]) && length != 8);
    if (is_reply) {
      if (!this->foreign_) {
        this->foreign_ = true;
        this->finish_write_("cancelled: foreign gateway heard");
        ESP_LOGE(TAG, "a foreign 0x0F responder answered (fc %02X) - going silent until cleared", function);
      }
      return;
    }

    if (function == 0x17 && length == 29 && be16(p + 2) == 0x0730 && be16(p + 4) == 8 &&
        be16(p + 6) == 0x071C && be16(p + 8) == 8 && p[10] == 16) {
      this->on_challenge_(p + 11);
      return;
    }
    if (function == 0x10 && length >= 9 && length == 9 + size_t(p[6])) {
      this->on_publication_(p, length, now);
      return;
    }
    if (function == 0x03 && length == 8) {
      this->on_read_(be16(p + 2), be16(p + 4), now);
      return;
    }
    ESP_LOGD(TAG, "unhandled 0x0F frame fc %02X len %u", function, unsigned(length));
  }

  void on_challenge_(const uint8_t *challenge) {
    this->challenges_seen_++;
    if (!this->may_transmit_()) {
      ESP_LOGI(TAG, "challenge #%u seen, not answering (%s)", unsigned(this->challenges_seen_),
               this->enabled_ ? "foreign/key/tx" : "emulation off");
      return;
    }
    uint8_t frame[21];
    frame[0] = GW_ADDR;
    frame[1] = 0x17;
    frame[2] = 0x10;
    this->xxtea_(challenge, frame + 3);
    const uint16_t crc = crc16(frame, 19);
    frame[19] = uint8_t(crc & 0xFF);
    frame[20] = uint8_t(crc >> 8);
    this->tx_(frame, sizeof(frame));
    this->answered_ = true;
    this->answers_sent_++;
    ESP_LOGW(TAG, "challenge #%u answered", unsigned(this->challenges_seen_));
  }

  void on_publication_(const uint8_t *p, size_t length, uint32_t now) {
    const uint16_t start = be16(p + 2);
    const uint16_t count = be16(p + 4);
    if (size_t(p[6]) != size_t(count) * 2) return;

    std::vector<uint16_t> words(count);
    for (uint16_t k = 0; k < count; k++) {
      words[k] = be16(p + 7 + 2 * k);
      this->registers_[uint16_t(start + k)] = words[k];
    }
    const int index = page_index(start);
    if (index >= 0) {
      this->pages_[start] = words;
      this->read_mask_ &= ~(1UL << index);
    }

    // Echo-ACK, only once the session is approved (never before the handshake answer).
    if (this->approved_() && this->may_transmit_()) {
      uint8_t ack[8];
      memcpy(ack, p, 6);
      const uint16_t crc = crc16(ack, 6);
      ack[6] = uint8_t(crc & 0xFF);
      ack[7] = uint8_t(crc >> 8);
      this->tx_(ack, sizeof(ack));
      this->acks_sent_++;
    }

    if (start == this->write_page_ && this->write_state_ != WriteState::IDLE) this->on_write_page_(words, now);
  }

  void on_read_(uint16_t start, uint16_t quantity, uint32_t now) {
    if (start == MAILBOX_START && quantity == 6) {
      // Mailbox polls only happen inside a live session: joining one is allowed without the key.
      this->mailbox_polls_++;
      this->last_mailbox_ms_ = now;
      if (!this->may_transmit_()) return;
      if (!this->answered_ && !this->joined_) {
        this->joined_ = true;
        ESP_LOGW(TAG, "joined an already-live session");
      }
      uint16_t words[6] = {0, 0, 0, 0, 0, 0};  // genuine Eco 5 gateway idles with all zeros
      this->fill_mailbox_(words);
      uint8_t frame[17];
      frame[0] = GW_ADDR;
      frame[1] = 0x03;
      frame[2] = 12;
      for (int k = 0; k < 6; k++) {
        frame[3 + 2 * k] = uint8_t(words[k] >> 8);
        frame[4 + 2 * k] = uint8_t(words[k] & 0xFF);
      }
      const uint16_t crc = crc16(frame, 15);
      frame[15] = uint8_t(crc & 0xFF);
      frame[16] = uint8_t(crc >> 8);
      this->tx_(frame, sizeof(frame));
      return;
    }

    // Page pull: the controller reads our image of a page it was asked to take.
    if (!this->approved_() || !this->may_transmit_()) return;
    const std::vector<uint16_t> *image = nullptr;
    if (this->write_state_ == WriteState::REQUESTED && start == this->write_page_) {
      image = &this->staged_;
    } else {
      auto it = this->pages_.find(start);
      if (it != this->pages_.end()) image = &it->second;
    }
    if (image == nullptr || image->size() != quantity) {
      ESP_LOGW(TAG, "page pull %04X x%u not served (no matching image)", start, quantity);
      return;
    }
    std::vector<uint8_t> frame(5 + 2 * size_t(quantity));
    frame[0] = GW_ADDR;
    frame[1] = 0x03;
    frame[2] = uint8_t(2 * quantity);
    for (uint16_t k = 0; k < quantity; k++) {
      frame[3 + 2 * k] = uint8_t((*image)[k] >> 8);
      frame[4 + 2 * k] = uint8_t((*image)[k] & 0xFF);
    }
    const uint16_t crc = crc16(frame.data(), frame.size() - 2);
    frame[frame.size() - 2] = uint8_t(crc & 0xFF);
    frame[frame.size() - 1] = uint8_t(crc >> 8);
    this->tx_(frame.data(), frame.size());
    if (this->write_state_ == WriteState::REQUESTED && start == this->write_page_) {
      this->write_state_ = WriteState::PULLED;
      ESP_LOGI(TAG, "page %04X pulled by the controller with the new value", start);
    }
    (void) now;
  }

  // ---- mailbox and writes ----
  void fill_mailbox_(uint16_t words[6]) {
    uint32_t read = this->read_mask_;
    uint32_t push = 0;
    if (this->write_state_ == WriteState::REFRESHING) read |= (1UL << this->write_index_);
    if (this->write_state_ == WriteState::REQUESTED || this->write_state_ == WriteState::PULLED) {
      // Push AND read bit for the page, as the genuine gateway does (PROTOCOL 7.1).
      push |= (1UL << this->write_index_);
      read |= (1UL << this->write_index_);
    }
    words[0] = uint16_t((push >> 16) & 0x7FFF);  // W0 push, pages 16..30
    words[1] = uint16_t(push & 0xFFFF);          // W1 push, pages 0..15
    words[2] = uint16_t((read >> 16) & 0x7FFF);  // W2 read, pages 16..30
    words[3] = uint16_t(read & 0xFFFF);          // W3 read, pages 0..15
    if (this->want_alarm_page_) {
      words[4] = 0x0080;  // W4 bit 7: request the active-alarm page 085F (PROTOCOL 7.4)
      this->want_alarm_page_ = false;
    }
  }

  void on_write_page_(const std::vector<uint16_t> &words, uint32_t now) {
    for (const auto &item : this->write_items_)
      if (item.first - this->write_page_ >= words.size()) {
        this->finish_write_("failed: page shape changed");
        return;
      }
    auto all_match = [&]() {
      for (const auto &item : this->write_items_)
        if (words[item.first - this->write_page_] != item.second) return false;
      return true;
    };
    if (this->write_state_ == WriteState::REFRESHING) {
      if (all_match()) {
        this->finish_write_("done: value was already set");
        return;
      }
      this->staged_ = words;
      for (const auto &item : this->write_items_) this->staged_[item.first - this->write_page_] = item.second;
      this->write_state_ = WriteState::REQUESTED;
      this->write_started_ms_ = now;
      ESP_LOGI(TAG, "page %04X refreshed, staging %u word(s)", this->write_page_,
               unsigned(this->write_items_.size()));
      return;
    }
    if (this->write_state_ == WriteState::PULLED) {
      if (all_match())
        this->finish_write_("done: confirmed by the controller");
      else
        this->finish_write_("failed: controller republished a different value");
    }
  }

  void check_timeouts_(uint32_t now) {
    if (this->write_state_ == WriteState::REFRESHING && now - this->write_started_ms_ > REFRESH_TIMEOUT_MS)
      this->finish_write_("failed: page refresh timed out");
    if ((this->write_state_ == WriteState::REQUESTED || this->write_state_ == WriteState::PULLED) &&
        now - this->write_started_ms_ > WRITE_TIMEOUT_MS)
      this->finish_write_("failed: no confirmation within 20 s");
    if (this->read_mask_ != 0 && now - this->read_started_ms_ > REFRESH_TIMEOUT_MS) this->read_mask_ = 0;
    if (this->session_live_(now) && this->write_state_ == WriteState::IDLE &&
        now - this->last_read_all_ms_ > READ_ALL_PERIOD_MS) {
      this->last_read_all_ms_ = now;
      this->request_read_all(now);
    }
    // Keep the active-alarm page fresh: in a live session the controller publishes 085F only
    // on change or on request (PROTOCOL 7.4), so poll it on a timer.
    if (this->session_live_(now) && now - this->last_alarm_req_ms_ > ALARM_POLL_PERIOD_MS) {
      this->last_alarm_req_ms_ = now;
      this->want_alarm_page_ = true;
    }
  }

  void finish_write_(const char *result) {
    if (this->write_state_ == WriteState::IDLE) return;
    this->write_state_ = WriteState::IDLE;
    this->set_status_(this->write_label_ + ": " + result);
    ESP_LOGW(TAG, "%s (page %04X): %s", this->write_label_.c_str(), this->write_page_, result);
  }

  bool reject_(const char *reason, uint16_t address, uint16_t value) {
    ESP_LOGW(TAG, "write %04X = %u rejected: %s", address, value, reason);
    this->set_status_(std::string("rejected: ") + reason);
    return false;
  }

  void set_status_(const std::string &text) { this->last_write_result_ = text; }

  // ---- XXTEA, n = 4 words, 19 rounds (PROTOCOL 6.1) ----
  void xxtea_(const uint8_t challenge[16], uint8_t out[16]) const {
    uint32_t v[4];
    for (int i = 0; i < 4; i++)
      v[i] = uint32_t(challenge[4 * i]) | (uint32_t(challenge[4 * i + 1]) << 8) |
             (uint32_t(challenge[4 * i + 2]) << 16) | (uint32_t(challenge[4 * i + 3]) << 24);
    const uint32_t delta = 0x9E3779B9u;
    const int n = 4;
    uint32_t sum = 0, z = v[n - 1], y;
    for (int rounds = 6 + 52 / n; rounds > 0; rounds--) {
      sum += delta;
      const uint32_t e = (sum >> 2) & 3;
      for (int q = 0; q < n; q++) {
        y = v[(q + 1) % n];
        const uint32_t mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^
                            ((sum ^ y) + (this->key_[(q & 3) ^ e] ^ z));
        v[q] += mx;
        z = v[q];
      }
    }
    for (int i = 0; i < 4; i++) {
      out[4 * i] = uint8_t(v[i]);
      out[4 * i + 1] = uint8_t(v[i] >> 8);
      out[4 * i + 2] = uint8_t(v[i] >> 16);
      out[4 * i + 3] = uint8_t(v[i] >> 24);
    }
  }

  // ---- state ----
  bool initialised_{false};
  bool enabled_{false};
  bool writes_allowed_{false};
  bool key_ok_{false};
  bool foreign_{false};
  bool answered_{false};
  bool joined_{false};
  uint32_t key_[4]{0, 0, 0, 0};
  TxFunction tx_;

  std::vector<uint8_t> buffer_;
  uint32_t last_rx_ms_{0};

  std::map<uint16_t, uint16_t> registers_;
  std::map<uint16_t, std::vector<uint16_t>> pages_;

  uint32_t read_mask_{0};
  uint32_t read_started_ms_{0};
  uint32_t last_read_all_ms_{0};
  bool want_alarm_page_{false};
  uint32_t last_alarm_req_ms_{0};

  WriteState write_state_{WriteState::IDLE};
  uint16_t write_page_{0};
  int write_index_{0};
  std::vector<std::pair<uint16_t, uint16_t>> write_items_;  // (register address, value)
  std::string write_label_{""};
  uint32_t write_started_ms_{0};
  std::vector<uint16_t> staged_;
  std::string last_write_result_{"none"};

  uint32_t challenges_seen_{0};
  uint32_t answers_sent_{0};
  uint32_t acks_sent_{0};
  uint32_t mailbox_polls_{0};
  uint32_t last_mailbox_ms_{0};
};

static Gateway G;  // single instance, used from YAML lambdas as tgw::G

}  // namespace tgw
}  // namespace esphome
