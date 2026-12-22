# Thermia iTec Eco ESPHome Integration

An ESPHome-based local gateway and diagnostics integration for the Thermia iTec Eco
heat pump family on the Danfoss DHP-AQ bus.

It replaces the need for the Thermia cloud gateway by emulating the pump's local
0x0F online-gateway and 0x0A room-sensor devices. The integration exposes pump
status, settings, controls, alarms, room temperature, and hot-water controls in
Home Assistant.

> [!WARNING]
> This project is beta software and writes to a live heat-pump bus. It is
> intended for experienced users who can safely isolate and work on RS485
> equipment. Verify all hardware and settings before enabling any write or
> gateway feature.

## Features

- Read-only monitoring of temperatures, operating state, circulation, compressor,
  alarms, settings, and bus health.
- Room-sensor emulation on Modbus slave `0x0A`.
- Local online-gateway emulation on Modbus slave `0x0F`.
- Home Assistant climate, temperature, setpoint, and hot-water controls.
- Whitelist-based gateway writes with read-back confirmation.
- Hot-water block scheduling and automatic/controller clock synchronization.
- Fail-closed behavior for stale room-sensor data, foreign devices, and
  interrupted sessions.
- Local ESPHome diagnostics for Wi-Fi, memory, reset reason, bus activity, and
  gateway state.

## Verified hardware

- Thermia iTec ECO Total HQ
- Thermia iTec Eco 8
- Thermia iTec Eco 5
- Waveshare ESP32-S3-RS485-CAN
- Waveshare ESP32-S3-RS485-CAN-U

### Tested configuration

- Heat pump: Thermia iTec Eco 5
- Display version: 2.4.2
- Emulation device: Waveshare ESP32-S3-RS485-CAN
- The Waveshare ESP32-S3-RS485-CAN is powered by USB-C

### Cable connection

Use an RJ45 cable wired according to T568B (norm B), with the RJ45 connector
on one end and the cable conductors exposed on the other end:

| Cable end | Connection |
| --- | --- |
| RJ45 connector | Plug into port `123` on the Thermia iTec Eco 5 |
| Cut, exposed end | Wire directly to the Waveshare ESP32-S3-RS485-CAN |

At the cut end, connect the conductors as follows:

| Cable conductor | Waveshare terminal |
| --- | --- |
| White/brown | `A+` |
| White/blue | `B-` |

The opposite end remains a complete RJ45 connector. No RJ45 connector is
installed on the cut and wired end.

The ESP32-S3 configuration expects an onboard isolated RS485 transceiver:

| Signal | GPIO |
| --- | --- |
| RS485 RX | GPIO18 |
| RS485 TX | GPIO17 |
| RS485 DE/RE | GPIO21 |

Bus settings are `9600 baud, 8 data bits, even parity, 1 stop bit`.

Connect the ESP32-S3 RS485 `A` and `B` terminals to the corresponding terminals
on the heat pump's DHP-AQ bus. Follow the heat pump and RS485 board
documentation for termination, polarity, shielding, and grounding.

## Installation

1. Install ESPHome and add this repository as an ESPHome device configuration,
   or compile `thermia-itec-eco.yaml` from an ESPHome builder.
2. Add the required values to `secrets.yaml`:

   ```yaml
   wifi_ssid: "your-wifi-ssid"
   wifi_password: "your-wifi-password"
   thermia_api_encryption_key: "your-base64-api-key"
   thermia_ota_password: "your-ota-password"
   thermia_fallback_password: "your-fallback-access-point-password"
   thermia_gateway_key: "XX XX XX XX XX XX XX XX XX XX XX XX XX XX XX XX"
   ```

   Keep real credentials out of source control. The repository
   [secrets.yaml](secrets.yaml) is only an example template.

3. Generate an ESPHome API encryption key and use it for
   `thermia_api_encryption_key`.
4. For gateway emulation, provide the 16-byte key used by the local online
   gateway. Enter it as hexadecimal words separated by spaces.
5. Compile and flash the firmware over USB, then add the ESPHome device to Home
   Assistant.

## Room-sensor emulation

The heat pump polls slave `0x0A` approximately every 4.3 seconds. When
`Room Sensor Emulation (0x0A)` is enabled, the ESP can provide:

- Indoor temperature
- Target room setpoint
- Hot-water top-up request

Room-sensor emulation starts disabled after every boot. Transmission stops
automatically if input temperature data is stale or if a foreign physical room
sensor is detected on the bus.

Temperature input and the climate/setpoint controls are available in Home
Assistant. The configured data timeout defaults to 30 minutes.

## Local gateway emulation

The `gateway/` package emulates a Thermia Connect-style local gateway at slave
`0x0F`. It also exposes alarm, clock, schedule, and pump-setting entities.

Gateway emulation is disabled after boot:

1. Turn on `GW Emulation (0x0F)`.
2. Power-cycle the heat pump at the breaker.
3. During the pump's startup window, the gateway performs the XXTEA challenge
   handshake and joins the local session.

The gateway remains silent unless the emulation switch is on. It latches silent
if a foreign `0x0F` response is detected. `GW Clear Foreign Lock` can only clear
the lock after the foreign gateway has been removed.

Gateway writes are disabled independently. Keep `GW Writes Allowed` off unless
you explicitly need write controls.

The write whitelist is intentionally narrow and includes:

- Hot-water enabled
- Cooling enabled
- Cooling target temperature
- Hot-water block calendar schedule
- Pump clock

Each write is range checked, read-back verified, and limited to one operation at a time.

## Safety

- Emulation switches default to off after boot.
- Room-sensor transmission requires fresh Home Assistant data.
- Gateway emulation does not acknowledge a session before handshake or session
  verification.
- Gateway writes require a separate enabled write switch.
- Foreign-device detection prevents duplicate gateway or room-sensor responses.
- Bus direction is controlled through GPIO21 and should remain receive-biased
  except during a transmission.

Gateway and write behavior may differ across controller firmware or heat-pump
models. Candidate and unverified entities are marked as such in the ESPHome
configuration.

## Project structure

```text
thermia-itec-eco.yaml        Main ESPHome device configuration
gateway/thermia_gateway.yaml ESPHome entities and gateway controls
gateway/thermia_gateway.h    Bus protocol and gateway implementation
secrets.yaml                 Local secrets template
```

## Credits

- **Piotr Romanowski** - iTec Eco bus protocol analysis, room-sensor and gateway
  capture research.
- **ryckema** - register semantics and original Thermia iTec decoder architecture.
- **Lauri Ampuja** - ESPHome integration, Home Assistant controls, and safety
  guards.

Upstream references:

- [thermia-bus-sniffer](https://github.com/piotr-romanowski/thermia-bus-sniffer)
- [thermia-itec-docs](https://github.com/piotr-romanowski/thermia-itec-docs)
- [Thermia_itec](https://github.com/ryckema/Thermia_itec)
- [Thermia-ATEC-ESP-emulator-of-DCOM](https://github.com/fclauson/Thermia-ATEC-ESP-emulator-of-DCOM)

## License

Released under the [MIT License](LICENSE).