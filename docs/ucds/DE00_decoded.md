# Ford BCM As-Built — DID DE00, decoded from live UCDS RAM

Payload (50 bytes, VA 0x1e91fc38):

```
7d463f0ca3070a08132a41504100f5198202153c9800000b0b92c00400000011fd00280a2103000000040000000000000000
```

**Bit convention (VERIFIED, 36/37 against on-screen values):** the 50-byte blob is one
big-endian 400-bit integer; `value = (blob_be >> bit_start) & ((1<<width)-1)`,
where `width = bit_end - bit_start + 1`. Bit 0 is the LSB of the LAST byte.

Scaling/units come from the record itself (`+0x14` unit, `+0x18` mul, `+0x1C` div).


| # | Parameter | bits | raw | value |
|---|---|---|---|---|
| 0 | `BCD_PreWash` | 396..399 | 7 | 350 ms |
| 1 | `BCD_WashActivation` | 395..395 | 1 | NOT Active in Accessory |
| 2 | `BCD_WiperSystem_TeachIn_DTCdisable` | 394..394 | 1 | Disabled |
| 3 | `BCD_SmartModeFrontWiper_disable` | 393..393 | 0 | Enabled |
| 4 | `Wiper System` | 392..392 | 1 | Smart Wiper |
| 5 | `LOST_PK_CHIRP_CONF` | 391..391 | 0 | Disabled |
| 6 | `Drip Wipe Pause Time` | 384..390 | 70 | 7 s |
| 7 | `BCD_HornCfg` | 383..383 | 0 | Vehicle Horn |
| 8 | `TailgateTimer` | 378..382 | 15 | 750 ms |
| 9 | `BCD_TrunkIllum_enable` | 377..377 | 1 | Enabled |
| 10 | `FAO Request Enable` | 376..376 | 1 | Request Acknowledged |
| 11 | `BCD_BlowerOnSwitch` | 375..375 | 0 | Without BlowerOnSwitch |
| 12 | `BCD_DefrosterLEDControl` | 374..374 | 0 | LED controlled by BCM |
| 13 | `Reassignment_Enable_Cfg` | 373..373 | 0 | Disabled |
| 14 | `BCD_RearWindowDefroster` | 372..372 | 0 | With Rear Window Defroster |
| 15 | `BCD_TPMSSystem` | 370..370 | 1 | Combined TPMS NA / RoW |
| 16 | `BCD_TPMSSigSender` | 368..369 | 0 | BCM receiver |
| 17 | `BCD_CrashHornEnableCfg` | 366..367 | 2 | Disable |
| 18 | `IMSSensitivity` | 360..365 | 35 | 35 |
| 19 | `RainSensor_Carcode` | 352..359 | 7 | 7 |
| 20 | `BCD_AmbientLightSensor` | 351..351 | 0 | With Ambient Light Sensor |
| 21 | `BCD_AutoLightSensAvailable` | 350..350 | 0 | Without Auto Light Sensor |
| 22 | `Soak Time` | 344..349 | 10 | 1 s |
| 23 | `BCD_ManualOvrdDimming_Enabled` | 343..343 | 0 | Disabled |
| 24 | `OnePressGlobalOpen` | 342..342 | 0 | Without One-Press-Opening |
| 25 | `Wash Time` | 336..341 | 8 | 0.8 s |
| 26 | `TWakeUpActive` | 328..335 | 19 | 19 s |
| 27 | `BCD_HSW_Feature` | 325..327 | 1 | With HSW feature |
| 28 | `BMS_BattType` | 320..324 | 10 | 10 |
| 29 | `LoadShed2_Enable_cfg` | 318..319 | 1 | LoadShed2 transient enabled |
| 30 | `BCD_BatteryChargeCurve` | 312..317 | 1 | 1 |
| 31 | `BCD_RatedBatteryCap` | 304..311 | 80 | 80 Ah |
| 32 | `BCD_SunroofGlobalCmd_Type` | 303..303 | 0 | type 0 |
| 33 | `BCD_SWMType` | 302..302 | 1 | New SWM |
| 34 | `BCD_SunroofSpeedOutput_DTCdisable` | 301..301 | 0 | DTC Enabled |
| 35 | `BCD_NotInPark_BatterySaver_Regulatory_Cfg` | 300..300 | 0 | FALSE |
| 36 | `BCD_Cargo_Alarm_Unset` | 299..299 | 0 | Disabled |
| 37 | `BCD_TP_READ_IN_KVM` | 298..298 | 0 | false (BCM) |
| 38 | `AEIS_Enable_Cfg` | 297..297 | 0 | Enabled |
| 39 | `WasherFluidLevelSensor` | 296..296 | 1 | With Fluid level sensor |
| 40 | `BCD_AlternatorGearRatio` | 280..288 | 245 | 2.45 |
| 41 | `BCD_U_MaxInt_ZC` | 275..279 | 3 | 0.3V |
| 42 | `BCD_EngineClass` | 272..274 | 1 | 1 |
| 43 | `BCD_WiperAutoPark` | 271..271 | 1 | Disabled |
| 44 | `TECMSleep` | 266..270 | 0 | 0 min |
| 45 | `Fuel_Supply` | 264..265 | 2 | DECOS |
| 46 | `DefRearTime` | 258..263 | 0 | 14 min |
| 47 | `BCD_FuelPump` | 256..257 | 2 | Without FuelPump |
| 48 | `BCD_HVACUnlockPurge` | 254..254 | 0 | Disabled |
| 49 | `BCD_TargetIChargeRegen` | 250..253 | 5 | 5A |
| 50 | `BCD_ImpactTrigger` | 248..249 | 1 | With Impact Trigger |
| 51 | `BCD_OBDII_protection_activation` | 247..247 | 0 | OBDII protection feature deactivated |
| 52 | `BCD_FLS_Location` | 246..246 | 0 | FLS connected to BCM |
| 53 | `BCD_StartDelayTime` | 240..245 | 60 | 60 s |
| 54 | `BCD_TCU_GatewayType` | 239..239 | 1 | [IPC] |
| 55 | `BCD_ProfilePersonalization` | 238..238 | 0 | passive profile personalization (Non-CGEA 1.3) |
| 56 | `BCD_ClimateSystem` | 235..237 | 3 | EATC |
| 57 | `KeyPad_Enable_Cfg` | 234..234 | 0 | without Keypad (default) |
| 58 | `PrkLckCtl_Regulatory_Cfg` | 233..233 | 0 | Not Allowed |
| 59 | `BSI_OpenDTC_Cfg` | 232..232 | 0 | Not Used |
| 60 | `BCD_Locking_V408_Kombi_VAN_cfg` | 231..231 | 0 | Kombi (passenger) |
| 61 | `BCD_Locking_CargoSuperRelocking_cfg` | 230..230 | 0 | Without Cargo Super Relocking |
| 62 | `BCD_Locking_CargoUnlock_cfg` | 228..229 | 0 | Unlock Default (Passenger Vehicle) |
| 63 | `BCD_Locking_RearLeftSlidingDoor_cfg` | 227..227 | 0 | Without Rear Left Sliding Door |
| 64 | `BCD_Locking_RearRightSlidingDoor_cfg` | 226..226 | 0 | Without Rear Right Sliding Door |
| 65 | `BCD_Locking_RearHingedCargoDoor_Tailgate_cfg` | 225..225 | 0 | With Tailgate |
| 66 | `BCD_Locking_Passenger_Comercial_cfg` | 224..224 | 0 | Passenger Vehicle |
| 67 | `RearWiperSyncTimer` | 216..223 | 0 | 0 s |
| 68 | `TInteriorLightOff` | 208..212 | 11 | 11 min |
| 69 | `TInteriorLightLocked` | 200..204 | 11 | 11 min |
| 70 | `BCD_RVC_type` | 199..199 | 1 | RVC LIN connection |
| 71 | `BCD_RVC_config` | 198..198 | 0 | Config0 |
| 72 | `BCD_SAS` | 196..196 | 1 | SAS available |
| 73 | `BCD_Display_Type` | 194..195 | 0 | Display type 0 |
| 74 | `BCD_Vss_Sleep` | 193..193 | 1 | Vss sleep enabled |
| 75 | `BCD_park_assist_override` | 192..192 | 0 | Override not allowed |
| 76 | `BCD_park_assist` | 191..191 | 1 | with park assist |
| 77 | `BCD_HMI_present` | 190..190 | 1 | with HMI |
| 78 | `BCD_RVC_overlay` | 184..189 | 0 | not defined |
| 79 | `TH_CR_AEIS_Cfg` | 176..183 | 4 | 4 s |
| 80 | `PrkLckCtl_D_Allw_Cfg` | 174..175 | 0 | LESS_PARK_LOCK_CTRL |
| 81 | `BCD_vehicle_type` | 168..173 | 0 | not defined |
| 82 | `BCD_HIDFailureDetectionMode` | 167..167 | 0 | HID Failure Detection Disabled |
| 83 | `BCD_AutoLockConfiguration` | 166..166 | 0 | Configuration Capability Enabled |
| 84 | `BCD_MaxVoltUpRampSlowRegen` | 160..165 | 0 | 0 V/sec |
| 85 | `BCD_DBLSidedPrkLightCFG` | 159..159 | 0 | Park Lights enabled for all lamps |
| 86 | `BCD_SingleSidedPrkLightCFG` | 158..158 | 0 | Single Sided Park Lights enabled |
| 87 | `BCD_MaxVoltUpRampFastRegen` | 152..157 | 0 | 0 V/sec |
| 88 | `BCD_HSW_AutoShutOffTime` | 148..151 | 1 | 10 minutes |
| 89 | `BCD_HSW_TempSetPt` | 144..147 | 1 | Level_1 heating |
| 90 | `BCD_ELC_Load_HSWM` | 143..143 | 1 | With PT ELC |
| 91 | `BCD_ELC_Load_RearPTC` | 142..142 | 1 | With PT ELC |
| 92 | `BCD_ELC_Load_FrontPTC` | 141..141 | 1 | With PT ELC |
| 93 | `BCD_ELC_Load_HFS` | 140..140 | 1 | With PT ELC |
| 94 | `BCD_ELC_Load_Mirrors` | 139..139 | 1 | With PT ELC |
| 95 | `BCD_ELC_Load_HRS` | 138..138 | 1 | With PT ELC |
| 96 | `BCD_ELC_Basic` | 136..137 | 1 | Inhibit of PCM/ECM request to turn ON electrical loads |
| 97 | `BCD_ConverterLoadControlChargeMode` | 130..131 | 0 | SRC |
| 98 | `BCD_ConverterLoadControlStopStart` | 129..129 | 0 | StopStart Allowed |
| 99 | `BCD_ConverterLoadControl` | 128..128 | 0 | Disabled |
| 100 | `BCD_RFREnabledInTransport` | 127..127 | 0 | [Inactive] RFR is switched OFF in Transport Mode when the BCM goes to deep sleep |
| 101 | `BCD_SOC_PrkLightOFF` | 120..126 | 40 | 40 % |
| 102 | `BCD_BCD_ShiftToP_Eval` | 118..118 | 0 | Shifting out of P allowed if PowerMode >= IgnitionOn_2 |
| 103 | `BCD_ApproachLightDisable` | 117..117 | 0 | Enabled |
| 104 | `BCD_T_DeltaRideOK` | 112..116 | 10 | 10s |
| 105 | `BCD_GlobalCloseTimeKV` | 108..111 | 2 | 0.5s |
| 106 | `BCD_GlobalCloseTime` | 104..107 | 1 | 0s |
| 107 | `BCD_CarModeSleepDelay` | 96..103 | 3 | 3s |
| 108 | `BCD_BSBattTSOFWCCNoRestart_Min` | 88..95 | 0 | 100s |
| 109 | `BCD_BSBattTSOFWCCStartStop_Min` | 80..87 | 0 | 200s |
| 110 | `BCD_ BSBattTSOFWCCNoRestart_Offset` | 76..79 | 0 | 30s |
| 111 | `BCD_ BSBattTSOFWCCStartStop_Offset` | 72..75 | 0 | 30s |
| 112 | `BCD_KeyUnsetTimer_activation` | 66..66 | 1 | Disabled (0 sec) |
| 113 | `BCD_TPMS_China_Cfg` | 64..65 | 0 | Non_China |
| 114 | `BCD_CombinedStopTurnLamps` | 56..56 | 0 | Separated Stop/Turn Lights |
| 115 | `BCD_ECVC_AxleRatio` | 32..47 | 0 | 0 Ratio |

## Verification notes

- Payload occurs EXACTLY ONCE in the 775 MB dump (VA 0x1e91fc38) - no second
  copy, so there is no ambiguity about which buffer is authoritative.
- 327 of 400 bits are claimed by the 116 fields. Bytes 43, 46, 47, 48, 49 carry
  no mapped field (reserved/padding).
- `TWakeUpActive` reads raw 19 (byte 8 = 0x13) where the older screenshot showed 5.
  It is exactly byte-aligned (bits 328..335) and BOTH neighbours decode correctly
  (`BMS_BattType`=10, `Wash Time`=0.8 s), so the alignment is proven and 19 is the
  value actually present in this read. The screenshot predates this Read; the
  difference is NOT a decode error, but it is unexplained - confirm on the car.
