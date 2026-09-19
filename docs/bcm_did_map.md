# BCM DID map — `JV6T-14C094-AD`

Source: `ucds_bcm_dids.log` (UCDS reading all DIDs, ISO-TP on `0x726`/`0x72E`) cross-referenced
with the UCDS parameter list in screen order.

**307 requests in the capture, 307 names in the list — exact 1:1 match in read order.**

## Validation

Standard UDS DIDs have fixed, spec-defined meanings, so they test the alignment independently
of the screenshots. All four present in the capture agree:

| DID | name from this mapping | expected |
|---|---|---|
| `F180` | Boot Software Identification | Boot Software Identification |
| `F188` | Vehicle Manufacturer ECU Software Number | Vehicle Manufacturer ECU Software Number |
| `F190` | Vehicle Identification Number | Vehicle Identification Number |
| `F124` | ECU Calibration Data #1 Number | ECU calibration data |

⇒ **4/4 agree.** The read order is the screen order.

## ★ Relevance to the remote-start work

| DID | name | note |
|---|---|---|
| **`4078`** | **Left Turn Indicator Duty Cycle** | reads `0x40003D51` |
| **`4079`** | **Right Turn Indicator Duty Cycle** | reads `0x40003D54` |
| **`DE49`** | **Remote Start Internal Signals** | direct RS observable |
| `DE46` | KeyAuthRqstScl | |
| `DE47` | KeyCheck | |
| `DE4A` | Vehicle Status Counter | |
| `DE54` | PATS Change Monitoring Flag | |

**This identifies the RS-session output.** `fun_80e10.md` showed `FUN_00080E10`/`FUN_0007F266`
drive `0x40003D51` and `0x40003D54` from FLAGS bit 24 — those are the **turn-indicator duty
cycles**, i.e. the hazard double-flash acknowledgement the operator observed on every
successful trigger. The "publish" path is literally the lamp output.

`DE49` "Remote Start Internal Signals" is a ready-made diagnostic view of RS state and should
be preferred over RAM peeks where it suffices.

## Full map (read order)

| # | DID | name | value read |
|---|---|---|---|
| 1 | `0202` | Number of Trouble Codes Set due to Diagnostic Test | `00` |
| 2 | `0329` | Barometric Pressure - High Resolution | `0163` |
| 3 | `0631` | Fuel Supply State | `00` |
| 4 | `203E` | TPMS Vehicle Motion Status - Calculated | `00` |
| 5 | `203F` | TPMS Warm Pressure (Pwarm) Calculation Status | `00` |
| 6 | `2040` | TPMS Learned Warm Pressure (Pwarm) Values | `02A1029702A202ACFFFFFFFF` |
| 7 | `2041` | TPMS Last Reset History Data | `032222FFFF02DD01453B8CDC45CBC5CA453BDDAF455D4FD0…` |
| 8 | `2042` | TPMS Frame Hit Rate Counters | `0000003C0000003700000037000000370000000000000000` |
| 9 | `2043` | TPMS Message Counters | `000000130000001100000011000000120000000000000000` |
| 10 | `2806` | Tire Pressure Monitoring System (TPMS) Warning Lamp Status | `00` |
| 11 | `280B` | Tire Pressure Monitoring System (TPMS) - Last Received Sensor Data | `455D4FD002583F46CE` |
| 12 | `280D` | Tire Pressure Monitoring System (TPMS) Status | `04` |
| 13 | `2813` | Left Front Tire Pressure - Barometric Compensated | `029B` |
| 14 | `2814` | Right Front Tire Pressure - Barometric Compensated | `028C` |
| 15 | `2815` | Right Rear Tire Pressure - Barometric Compensated (Outside On Dual Wheel) | `028C` |
| 16 | `2816` | Left Rear Tire Pressure - Barometric Compensated (Outside On Dual Wheel) | `0278` |
| 17 | `2817` | Inner Right Rear (IRR) Tire Pressure - Barometric Compensated (Only On Dual Wheel) | `010E` |
| 18 | `2818` | Inner Left Rear (ILR) Tire Pressure - Barometric Compensated (Only On Duel Wheels) | `010E` |
| 19 | `281C` | Tire Pressure Monitoring System (TPMS) Last Warning Event #1 | `03455D4FD00297027147FF02E0030402` |
| 20 | `281E` | Tire Pressure Monitoring System (TPMS) Last Warning Event #2 | `0145CBC5CA027E025848FF02E0030402` |
| 21 | `281F` | Tire Pressure Monitoring System (TPMS) Last Warning Event #3 | `00453B8CDC02AB028549FF02E0030402` |
| 22 | `2820` | Tire Pressure Monitoring System (TPMS) Last Warning Event #4 | `02453BDDAF022101FE54FF02DFE00402` |
| 23 | `2821` | Tire Pressure Monitoring System (TPMS) Last Warning Event #5 | `00453B8CDC01F901D657FF02DFDE0202` |
| 24 | `2827` | Placard Pressure - Front Tires | `21` |
| 25 | `2828` | Placard Pressure - Rear Tires | `21` |
| 26 | `2B00` | Brake Input Switch Status | `20000000` |
| 27 | `2B36` | Light Switch Module Diagnostic Information | `00000000` |
| 28 | `401B` | Alternator current | `00` |
| 29 | `401C` | Cumulative Discharge From Battery In Sleep Mode | `0064` |
| 30 | `401E` | Normalised Cumulative Battery Charge When Ignition Is On | `00DC` |
| 31 | `4021` | Normalized Cumulative Discharge From Battery When Engine On | `0032` |
| 32 | `4025` | Battery Quiesent Current - Low Range | `07B6` |
| 33 | `4026` | Normalised Cumulated Discharge From Battery When Engine Off | `0077` |
| 34 | `4027` | Vehicle Battery - Time In Service | `01B1` |
| 35 | `4028` | Vehicle Battery State Of Charge - Estimated | `49` |
| 36 | `4029` | Vehicle Battery Temperature - Estimated | `4F` |
| 37 | `402A` | Vehicle Battery Voltage | `7F` |
| 38 | `403C` | Latest Remote Key ID Received | `NRC 31` |
| 39 | `4060` | All Doors Lock and Ajar Input Signal Status 2 | `00150000` |
| 40 | `4066` | Door Status 2 | `F4000000` |
| 41 | `4067` | Impact Trigger Output Signal Frequency | `05` |
| 42 | `4068` | Right Dipped Beam Duty Cycle | `00` |
| 43 | `406B` | Keyless Entry Keypad Lamp Output Status | `NRC 31` |
| 44 | `406C` | Keyless Entry Keypad Switch Status | `NRC 31` |
| 45 | `4070` | Start Button Illumination Supply | `11` |
| 46 | `4073` | Right Stop Light Duty Cycle | `00` |
| 47 | `4074` | Left Stop Light Duty Cycle | `00` |
| 48 | `4075` | Left Dipped Beam Duty Cycle | `00` |
| 49 | `4076` | Left Position Lights Duty Cycle | `00` |
| 50 | `4077` | Right Position Lights Duty Cycle | `00` |
| 51 | `4078` | Left Turn Indicator Duty Cycle | `00` |
| 52 | `4079` | Right Turn Indicator Duty Cycle | `00` |
| 53 | `407B` | Center High Mounted Stop Light Duty Cycle | `00` |
| 54 | `407D` | Fog Light Duty Cycle - Rear | `00` |
| 55 | `407E` | License Plate Light Duty Cycle | `00` |
| 56 | `407F` | Central Lock Switch Indication Duty Cycle | `00` |
| 57 | `4080` | Front Heated Windshield Duty Cycle | `NRC 31` |
| 58 | `4081` | Rear Heated Window Duty Cycle | `00` |
| 59 | `4085` | Vehicle Battery B - Temperature | `23` |
| 60 | `4090` | Battery Current | `1F8D` |
| 61 | `4097` | Personal Settings Key ID | `00` |
| 62 | `409A` | Panic Alarm Status | `00000000` |
| 63 | `409C` | Battery Status | `00000000` |
| 64 | `409E` | Normalised Cumulative Discharge From Battery - Total | `0004` |
| 65 | `409F` | Unlock Request | `00` |
| 66 | `40A1` | Low Battery Charge Warning | `00` |
| 67 | `40A6` | Low Speed Collision Mitigation By Braking Permanent Denial Counter | `00` |
| 68 | `40A9` | Current Immobiliser Key ID | `00` |
| 69 | `40B3` | Alarm System Timers | `0000000000` |
| 70 | `40B8` | Security Horn Commanded State | `00` |
| 71 | `40BD` | Automatic Locking Function | `00000000` |
| 72 | `40BE` | Door Handle Button Press Time For Global Close | `05` |
| 73 | `40C0` | Passive Entry Central Lock Request | `00` |
| 74 | `40C1` | Passive Arming State | `00` |
| 75 | `40CC` | Delayed Accessory Output | `02` |
| 76 | `40CD` | Shift Interlock Circuit Status | `00` |
| 77 | `40D1` | Charge Mode | `00` |
| 78 | `4110` | Fuel Door/Flap Lock Actuator | `00` |
| 79 | `4117` | Fuel Level Sensor A | `01D0` |
| 80 | `411A` | Evaporator Temperature Sensor | `00B5` |
| 81 | `411D` | Requested Charge Voltage | `6A` |
| 82 | `411E` | Auxiliary heater | `00` |
| 83 | `411F` | Key Position | `01` |
| 84 | `4124` | Steering Wheel Diagnostic Information | `00000000` |
| 85 | `4128` | Cruise control switches | `NRC 31` |
| 86 | `4129` | Horn Switches | `00000000` |
| 87 | `412A` | Twilight sensor | `03A1` |
| 88 | `412D` | Remote Key Message | `00` |
| 89 | `4131` | Number of Programmed Remote Keys | `00` |
| 90 | `4132` | Body Transmission Switches | `00000000` |
| 91 | `4133` | Body Output Requests | `01000000` |
| 92 | `4134` | Inter ECU Hard WIred Signal Status | `00000000` |
| 93 | `4135` | Body input switches | `00000000` |
| 94 | `4137` | Electrical Steering Column Lock power supply | `00` |
| 95 | `4138` | Child Lock Status | `00` |
| 96 | `4145` | Unlock Command History | `0902010101010100000003010101010101BF34039102E1CA…` |
| 97 | `4147` | Lock Command History | `0901010101010000000103010101010101BF33DEB402E1CA…` |
| 98 | `4156` | Alarm state | `00` |
| 99 | `4174` | Alarm Trigger Counters | `00000000000000` |
| 100 | `4176` | Ambient Light Control Diagnostic Information | `000004FF` |
| 101 | `4179` | Lock and Alarm System Reduced Guard Status | `04` |
| 102 | `417B` | Brake Light Switch Active To Brake Torque Measured Delay | `0000` |
| 103 | `4186` | Lock Command History 2 | `9A066D99B666D19B84` |
| 104 | `418A` | Key Position Signal Quality Factor | `03` |
| 105 | `418E` | Unlock Command History 2 | `99E26819A066D19B44` |
| 106 | `41A1` | Stop-Start Function Control | `0000` |
| 107 | `41A5` | Battery Charge Balance | `3200` |
| 108 | `41A6` | Battery Monitoring Sensor Feature Status | `00000000` |
| 109 | `41A7` | Battery Status Calculation | `00000000` |
| 110 | `41A8` | Regenerative Charging Test Mode Status | `00` |
| 111 | `41A9` | Stop - Start Feature Inhibit Reasons | `00000000` |
| 112 | `41DA` | Ambient Light LED Power Supply Status | `01` |
| 113 | `421D` | Rear Auxiliary Heater Output | `NRC 31` |
| 114 | `4236` | Left Front Daytime Running Light Duty Cycle | `00` |
| 115 | `4237` | Right Front Daytime Running Light Duty Cycle | `00` |
| 116 | `423B` | Global Lock Operation Actuators History | `01BF33DEB601BF32E09801BF29C5BE01BF25879701BF2585…` |
| 117 | `4294` | Converter Load Control Input Status | `00` |
| 118 | `61BC` | Function Button Illumination | `NRC 31` |
| 119 | `61BD` | Background Illumination | `11` |
| 120 | `61C0` | Input Status | `08000000` |
| 121 | `61C3` | HVAC Switch States | `00000000` |
| 122 | `7106` | Distribution Relays Status | `08000000` |
| 123 | `7150` | External Lighting System Input Signal Status | `00000000` |
| 124 | `7151` | External Lighting System Output Signal Status | `00000000` |
| 125 | `7157` | Interior Lights 1 PWM Output Value | `FF` |
| 126 | `7158` | Interior Lights 2 PWM Output Value | `NRC 31` |
| 127 | `9857` | Blower Switch Status | `00` |
| 128 | `99A2` | Climate Control Outputs | `00000000` |
| 129 | `99A3` | Climate Control Switch Inputs | `00000000` |
| 130 | `A193` | Heated Windows System Output Signal Status | `00000000` |
| 131 | `A45F` | Key Switch System Input Signal Status | `00000000` |
| 132 | `A460` | Windscreen Wipers System Input Signal Status | `00800000` |
| 133 | `A461` | Windscreen Wipers System Output Signal Status | `00000000` |
| 134 | `A463` | Windscreen Washer System Output Signal Status | `00000000` |
| 135 | `A486` | Battery B Relay | `00000000` |
| 136 | `C005` | Configurable Engine Immobilizer | `01000000` |
| 137 | `C013` | Data Link Connector Alarm Trigger Counter | `00` |
| 138 | `C104` | PATS Number of Ignition Key Codes Supported | `02` |
| 139 | `C106` | MyKey Number Of Ignition Key Codes Supported | `00` |
| 140 | `C126` | Vehicle Security Access Status | `33` |
| 141 | `C140` | Alarm System Hardware Input Signal Status | `00000000` |
| 142 | `C150` | All Doors Lock and Ajar Input Signal Status | `80004000` |
| 143 | `C151` | All Doors Lock and Ajar Output Signal Status | `00000000` |
| 144 | `C152` | Childlock System Input Signal Status | `00000000` |
| 145 | `C154` | Hood and Tailgate Input Signal Status | `00000000` |
| 146 | `C159` | Horn System Output Status | `00000000` |
| 147 | `C190` | Crank Determination Factors | `00000000` |
| 148 | `C1A3` | PATS System Status | `00600000` |
| 149 | `C259` | Central Lock Status | `00` |
| 150 | `D004` | Vehicle Communication Bus A Network Management States | `272625242B` |
| 151 | `D007` | Number of DTCs For Which It Is Possible To Store Snapshot/Extended Data | `0A` |
| 152 | `D100` | Active Diagnostic Session | `01` |
| 153 | `D10F` | MSCAN Network Management State | `202B272221` |
| 154 | `D112` | ECU Power Supply Voltage | `9B` |
| 155 | `D115` | Vehicle Speed (D115) | `0000` |
| 156 | `D12B` | Start Address of Central Configuration Information | `00008000` |
| 157 | `D703` | Internal Fail Code | `0000` |
| 158 | `DD00` | Global Real Time | `BF3455E6` |
| 159 | `DD01` | Total Distance | `02E1CA` |
| 160 | `DD02` | Main ECU Voltage Supply | `31` |
| 161 | `DD04` | In-Car temperature | `6E` |
| 162 | `DD06` | Power Mode | `62` |
| 163 | `DD82` | LSCMbB Failure | `00` |
| 164 | `DD84` | Control Module Software Assertion Info | `0000` |
| 165 | `DD85` | SCL data snapshot | `070000FC` |
| 166 | `DD86` | Target1 Snapshot | `00` |
| 167 | `DD87` | Control Module Internal Failures | `00` |
| 168 | `DD88` | RStart Interrupted Snapshot | `000000` |
| 169 | `DD89` | ERT entries | `0000` |
| 170 | `E103` | Car Configuration Parameter Faults | `000000000000000000000000000000000000000000` |
| 171 | `E201` | Central Configuration Software Download Start Memory Address | `00008000` |
| 172 | `E203` | Curently Loaded Central Configuration Data Block Size | `0000` |
| 173 | `EE02` | My Key Table | `NRC 31` |
| 174 | `EE03` | Available Delta Power | `FF9C` |
| 175 | `EE04` | Configurable Conventional Power Pack | `01` |
| 176 | `EE08` | I_OK | `00` |
| 177 | `EE09` | U_OK | `00` |
| 178 | `EE0A` | BSBattCurrentFlt | `1F8C` |
| 179 | `EE0B` | BMS Battery Voltage Filtered | `C6` |
| 180 | `EE0C` | Status of voltage sensitive loads | `02` |
| 181 | `EE0D` | TIME_REFRESH | `00` |
| 182 | `EE0E` | BatteryRefreshNeed | `00` |
| 183 | `EE0F` | ChargeVoltageReqCC | `6A` |
| 184 | `EE10` | TimeRefresh_U_I_OK | `00` |
| 185 | `EE11` | TotalTimeRefresh | `00` |
| 186 | `EE12` | AH_REFRESH | `00` |
| 187 | `EE13` | LoadShed2_State | `00` |
| 188 | `EE14` | SteeringEventTimer_LS2TransTimer | `0000` |
| 189 | `EE15` | LS2Contin_Timers | `000000000000` |
| 190 | `EE16` | LS2Contin_Parameters | `003C00F0001E0A057A` |
| 191 | `EE18` | LS2Trans_parameters | `0A0A04019000640005700A0A` |
| 192 | `EE19` | PtcHeater_FastDecreaseRate | `0A` |
| 193 | `EE1F` | ESCLSupplyFB | `00` |
| 194 | `EE20` | FuelPumpSupplyFB | `00` |
| 195 | `EE2A` | Integrator_Inhibit | `00` |
| 196 | `EE2B` | VoltageOffsetZC | `00` |
| 197 | `EE2C` | DeltaErrorSoC | `0000` |
| 198 | `EE2D` | BSBattQCapAh_Start | `00` |
| 199 | `EE2E` | BSBattSoC_Start | `00` |
| 200 | `EE2F` | ChargeVoltageReqZC | `6A` |
| 201 | `EE30` | CarMode CAN Signal | `00` |
| 202 | `EE39` | GlobalCloseTime | `00` |
| 203 | `EE3A` | IdentifyComplete | `00` |
| 204 | `EE3E` | Target_Current | `00` |
| 205 | `EE3F` | I_Error_ZC | `00` |
| 206 | `EE41` | SunroofGlobalCloseCtrl | `NRC 31` |
| 207 | `EE42` | Shark 1 Control code | `00` |
| 208 | `EE46` | SunroofTaxiSpeedOutput | `0000` |
| 209 | `EE4C` | BSConsistencyFaultFlt | `00` |
| 210 | `EE4D` | BSFaultFlt | `00` |
| 211 | `EE4E` | BuildTorqueReserveTimer | `0F` |
| 212 | `EE55` | Consistency Block | `00` |
| 213 | `EE56` | MaxVoltageSlowRegen_IN | `000205080F4B555A64` |
| 214 | `EE57` | MaxVoltageSlowRegen_OUT | `9191919187919191918791919191878787878787` |
| 215 | `EE5D` | StartStopEnable | `00` |
| 216 | `EE63` | FrontBatteryAmbientTemp | `1A` |
| 217 | `EE64` | EngineOffTime | `00003AD6` |
| 218 | `EE68` | TailgateLocked | `00` |
| 219 | `EE70` | ShutdownVoltage | `73` |
| 220 | `EE77` | MaxVoltageFastRegen_IN | `000205080F4B555A64` |
| 221 | `EE78` | MaxVoltageFastRegen_OUT | `9595959187959595918795959591878787878787` |
| 222 | `EE7A` | BatteryRefreshOK | `00` |
| 223 | `EE7B` | RecBatteryVoltage | `87` |
| 224 | `EE85` | Stored Rolling Codes | `NRC 31` |
| 225 | `EE86` | Last Received Rolling Code KVM | `NRC 31` |
| 226 | `EE87` | OBDIIProtectionStatus | `NRC 31` |
| 227 | `EE88` | AlarmTimerOBDIIProtection | `NRC 31` |
| 228 | `EE89` | Rollcode anti-scan timer | `NRC 31` |
| 229 | `EE8A` | HSCAN Network Management State | `0300010300` |
| 230 | `EE8C` | DDStatusQFCounter | `14` |
| 231 | `EE8D` | Last Received Rolling Code TCU | `NRC 31` |
| 232 | `EE8E` | Last Received Rolling Code VCSCM | `NRC 31` |
| 233 | `EEB3` | VehActualCurrent | `00` |
| 234 | `EEB4` | NoVQResponse | `00` |
| 235 | `EEB5` | VQConverterState | `00` |
| 236 | `EEB6` | VQConverterMode | `00` |
| 237 | `EEB7` | VQMInCar | `00` |
| 238 | `EEB9` | Enable Regenerative Charging and Battery Refresh | `00` |
| 239 | `EEBC` | EstLoadCtrlCurrAct | `00` |
| 240 | `EEBF` | TargetSoC | `50` |
| 241 | `EEC2` | Battery Condition | `00` |
| 242 | `EEC8` | Number of HS CAN BusOff happened | `00` |
| 243 | `EEC9` | History of Autosar NWM states (MSCAN) | `0300010300` |
| 244 | `EECA` | History of Autosar NWM states (XCAN) | `0001030001` |
| 245 | `EECE` | BattDiagWarn_D_Actl | `00` |
| 246 | `EED8` | KeyAuthRqstScl | `00` |
| 247 | `EED9` | KeyCheck | `00` |
| 248 | `EEDA` | OMAInitReq | `00` |
| 249 | `EEE5` | Remote Start Internal Signals | `00` |
| 250 | `EEF4` | Vehicle Status Counter | `03D2BE` |
| 251 | `EEF5` | ITO Mode | `00` |
| 252 | `EEF8` | PTC Heater Activation Signals | `000000000000` |
| 253 | `EEF9` | Converter Load Status | `00` |
| 254 | `EEFC` | PATS Change Monitoring Flag | `00` |
| 255 | `F106` | Vehicle Configuration Parameters | `FC990A020201980101010B02100400050205010202010201…` |
| 256 | `F10A` | ECU Cal-Config Part Number | `4A5636542D3134433430332D414200000000000000000000` |
| 257 | `F110` | On-line Diagnostic Database Reference Number | `44532D4A5636542D3134413037332D424200000000000000` |
| 258 | `F112` | ECU Assembly Number | `303030303030303030303000000000000000000000000000` |
| 259 | `F114` | Vehicle Information Section | `5700318273713030350D0A57463041585857504D41454C33…` |
| 260 | `F115` | HS CAN ECU Addresses | `0E602664E097E12130933795360034060000000000000000…` |
| 261 | `F116` | MS CAN ECU Addresses | `0CE340003133204441C175000091C4C60000000000000000…` |
| 262 | `F124` | ECU Calibration Data #1 Number | `4A5636542D3134433039352D414200000000000000000000` |
| 263 | `F129` | Private Sub Node #1 Part Number | `474A35542D3139473439302D414300303039000000010000` |
| 264 | `F12A` | Private Sub Node #2 Part Number | `000000000000000000000000000000000000000000000000` |
| 265 | `F12B` | Private Sub Node #3 Part Number | `000000000000000000000000000000000000000000000000` |
| 266 | `F12D` | Private Sub Node #5 Part Number | `454832322D3139473232392D424100000000000000000000` |
| 267 | `F12E` | Private Sub Node #6 Part Number | `4156364E2D31354B3630372D414700000000000000000000` |
| 268 | `F12F` | Private Sub Node #7 Part Number | `(no response)` |
| 269 | `F130` | Private Sub Node #8 Part Number | `(no response)` |
| 270 | `F132` | Private Sub Node #10 Part Number | `(no response)` |
| 271 | `F133` | Private Sub Node #11 Part Number | `(no response)` |
| 272 | `F134` | Private Sub Node #12 Part Number | `(no response)` |
| 273 | `F136` | Private Sub Node #14 Part Number | `000000000000000000000000000000000000000000000000` |
| 274 | `F145` | Private Sub Node #5 Serial Number | `33363338333536303F3F3F3F00000000` |
| 275 | `F14A` | Private Sub Node #10 Serial Number | `30323131413034313231330000000000` |
| 276 | `F162` | Software Download Specification Version | `05` |
| 277 | `F163` | Diagnostic Specification Version | `03` |
| 278 | `F166` | NOS Message Database #1 Version Number | `NRC 31` |
| 279 | `F16A` | Global Generic Central Configuration Specification Version | `04` |
| 280 | `F180` | Boot Software Identification | `01464F52442D50424C2D5630313400000000000000000000…` |
| 281 | `F188` | Vehicle Manufacturer ECU Software Number | `4A5636542D3134433039342D414400000000000000000000` |
| 282 | `F190` | Vehicle Identification Number | `57463041585857504D41454C333236303000000000000000` |
| 283 | `F1F0` | Lear internal software version | `424C3139303631342E313430302E7631322E390000000000` |
| 284 | `F40D` | Vehicle Speed Sensor | `00` |
| 285 | `FD00` | Digital and Analog inputs to uc | `040081F9040000037A0000080028008A80900000000003A1…` |
| 286 | `FD01` | Sleep indication | `EFBFFF030300A7` |
| 287 | `FD03` | Last Wake Up Source | `000000800000000000000000BF343C330000000000000000…` |
| 288 | `FD0B` | Key Off Load Buffer | `EFBFFF030300A7BF345604EFBFFF030000A7BF345604EFBF…` |
| 289 | `FD0C` | Body Control Module Usage | `80` |
| 290 | `FD0D` | Receiver Center Frequency | `01` |
| 291 | `FD11` | TPMS Low Warning Thresholds - Front Tires | `NRC 22` |
| 292 | `FD12` | TPMS Low Warning Thresholds - Rear Tires | `NRC 22` |
| 293 | `FD29` | TPMS Transmiter Fault Timers | `NRC 22` |
| 294 | `FD2D` | TPMS Sensors - RSSI | `000000000000000000000000` |
| 295 | `FD36` | TPMS Low Warning Thresholds - Front Tires (New Model) | `021A0212027F0275` |
| 296 | `FD37` | TPMS Low Warning Thresholds - Rear Tires (New Model) | `0223021B000000000289028000000000` |
| 297 | `FD38` | TPMS Warm Vehicle Motion Timer | `0000` |
| 298 | `FD39` | AutoLearn Vehicle Motion Timer | `0000` |
| 299 | `FD3A` | TPMS Streaming Mode Status | `00` |
| 300 | `FD3B` | TPMS Last Re-Assignment Mode Activation | `02BB0E` |
| 301 | `FD3C` | (TPMS) Last Warning Event all Tires | `02C902C902B50297010E010E453B8CDC45CBC5CA453BDDAF…` |
| 302 | `FD3D` | Tire Pressure Filter Control | `00` |
| 303 | `FD3E` | RF Internal Receiver State | `BF0201000201000EE403000000000000000000E100E200E3…` |
| 304 | `FD3F` | TPMS Transmitter Fault N Timers | `000000000000000000000000` |
| 305 | `FD40` | TPMS Transmitter Fault P Timers | `000000000000000000000000` |
| 306 | `FD41` | TPMS Alert Median Pressure | `000000000000000000000000` |
| 307 | `FD42` | TPM_VehMotion Information | `0214` |
