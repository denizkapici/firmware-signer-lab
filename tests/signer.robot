*** Settings ***
Documentation     Firmware behaviour on the simulated STM32F407 (UART4, PD12)
...               with its secure element (a second simulated MCU on USART3).
Resource          ${RENODEKEYWORDS}
Resource          secure_element.resource
Library           String
Library           Process
Suite Setup       Setup
Suite Teardown    Teardown
Test Setup        Prepare Signer
Test Teardown     Test Teardown

*** Variables ***
${ID_A}           aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
${ID_B}           bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
${DIGEST_A}       aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
${DIGEST_B}       bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
${FIELDS_A}       ${ID_A} ${DIGEST_A} staging 1800000000
${FIELDS_B}       ${ID_B} ${DIGEST_B} production 1800000001
${SIGNATURE}      [0-9a-f]{128}
${COUNT}          [1-9][0-9]*
${KEYSTORE}       0x0800C000
${APPROVAL_WAIT}  120

*** Keywords ***
Prepare Signer
    Create Signer Machine
    Connect Secure Element
    Start Signer

Prepare Signer Without Secure Element
    Create Signer Machine
    Create Terminal Tester    sysbus.uart4    timeout=5    machine=SignerLab    defaultPauseEmulation=true
    Start Emulation
    Wait For Line On Uart    ^WARN NO_SECURE_ELEMENT$    treatAsRegex=true
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true

Create Signer Machine
    Reset Emulation
    Create Secure Element
    Execute Command    mach create "SignerLab"
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../simulation/signer.repl
    # Emulate a factory-blank chip: sectors 2-8 read 0xFF.
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-16k.bin 0x08008000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-16k.bin 0x0800C000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-64k.bin 0x08010000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-128k.bin 0x08020000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-128k.bin 0x08040000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-128k.bin 0x08060000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-128k.bin 0x08080000
    # Signed application in slot A, written once like a real flash image.
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/signer-slot-a.bin 0x08020000
    # On every reset the bootloader starts and verifies slot A.
    Execute Command    macro reset "sysbus LoadELF @${CURDIR}/../firmware/build/bootloader.elf"
    Execute Command    runMacro $reset

Start Signer
    Create Terminal Tester    sysbus.uart4    timeout=3    machine=SignerLab    defaultPauseEmulation=true
    Start Emulation
    Wait For Line On Uart    ^BOOT SLOT A OK version=1$    treatAsRegex=true
    Wait For Line On Uart    ^INFO SECURE_ELEMENT$    treatAsRegex=true
    Wait For Line On Uart    ^INFO KEY_GENERATED$    treatAsRegex=true
    Wait For Line On Uart    ^INFO COUNTER 0$    treatAsRegex=true
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true

Approve Request
    [Arguments]    ${fields}
    Request Should Be Pending    ${fields}
    Choose Code On Secure Element    ${fields}
    ${line}=    Wait For Line On Uart    ^APPROVED3 ${fields} ${COUNT} ${SIGNATURE}$    treatAsRegex=true
    ${counter}=    Evaluate    int($line.Line.split(" ")[5])
    RETURN    ${counter}

Read Device Public Key
    Write Line To Uart    PUBKEY    waitForEcho=false
    ${line}=    Wait For Line On Uart    ^PUBKEY [0-9a-f]{64}$    treatAsRegex=true
    ${key}=    Evaluate    $line.Line.split(" ")[1]
    Should Not Be Equal As Strings    ${key}    d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
    RETURN    ${key}

Send Command And Expect
    [Arguments]    ${command}    ${response}
    Write Line To Uart    ${command}    waitForEcho=false
    Wait For Line On Uart    ^${response}$    treatAsRegex=true

LED State Should Be
    [Arguments]    ${expected}
    ${state}=    Execute Command    sysbus.gpioPortD.statusLed State
    ${state}=    Strip String    ${state}
    Should Be Equal As Strings    ${state}    ${expected}

Power Cycle Until Signer Started
    Power Cycle
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true

Request Should Be Pending
    [Arguments]    ${fields}
    Unlock Secure Element
    Send Command And Expect    REQUEST3 ${fields}    PENDING3 ${fields}

Restart With Counter Log
    [Arguments]    ${image}    ${expected_counter}
    Execute Command    pause
    On Secure Element    sysbus LoadBinary @${image} 0x08008000
    Power Cycle
    Wait For Line On Uart    ^INFO KEY_LOADED$    treatAsRegex=true
    Wait For Line On Uart    ^INFO COUNTER ${expected_counter}$    treatAsRegex=true
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true

Make Counter Log
    [Arguments]    @{arguments}
    ${directory}=    Evaluate    tempfile.mkdtemp(prefix="signer-counter-")    modules=tempfile
    ${image}=    Set Variable    ${directory}/counter.bin
    ${result}=    Run Process    %{SIGNER_HOST_PYTHON=python3}
    ...    ${CURDIR}/make_counter_log.py    ${image}    @{arguments}
    Should Be Equal As Integers    ${result.rc}    0    ${result.stderr}
    RETURN    ${image}

*** Test Cases ***
PING Should Return PONG
    Send Command And Expect    PING    PONG

STATUS Should Return READY
    Send Command And Expect    STATUS    READY

Unknown Command Should Be Rejected
    Send Command And Expect    X    ERR UNKNOWN_COMMAND
    # The approval button is gone: so is the command that read it.
    Send Command And Expect    BUTTON    ERR UNKNOWN_COMMAND
    Send Command And Expect    PING    PONG

Removed V1 And V2 Requests Should Be Rejected
    Send Command And Expect    REQUEST A0000001 ${DIGEST_A}    ERR UNKNOWN_COMMAND
    Send Command And Expect    REQUEST2 ${FIELDS_A}    ERR UNKNOWN_COMMAND
    LED State Should Be    False
    Send Command And Expect    STATUS    READY

LED Should Turn On And Off
    LED State Should Be    False
    Send Command And Expect    LED ON    OK LED ON
    LED State Should Be    True
    Send Command And Expect    LED OFF    OK LED OFF
    LED State Should Be    False

255 Characters Should Be Accepted As A Complete Command
    ${command}=    Evaluate    "A" * 255
    Send Command And Expect    ${command}    ERR UNKNOWN_COMMAND
    Send Command And Expect    PING    PONG

256 Characters Should Be Rejected And Parser Should Recover
    ${command}=    Evaluate    "A" * 256
    Send Command And Expect    ${command}    ERR COMMAND_TOO_LONG
    Send Command And Expect    PING    PONG

Invalid Character Should Be Rejected And Parser Should Recover
    Execute Command    sysbus.uart4 WriteChar 0x00
    Execute Command    sysbus.uart4 WriteChar 0x0D
    Wait For Line On Uart    ^ERR INVALID_CHARACTER$    treatAsRegex=true
    Send Command And Expect    PING    PONG

SysTick Should Count Milliseconds Without UART Input
    # Symbol address from the application ELF (Renode runs the bootloader ELF).
    ${nm}=    Run Process    arm-none-eabi-nm    ${CURDIR}/../firmware/build/signer.elf
    Should Be Equal As Integers    ${nm.rc}    0    ${nm.stderr}
    ${address}=    Evaluate    "0x" + [l.split()[0] for l in $nm.stdout.splitlines() if l.endswith(" system_milliseconds")][0]
    ${before}=    Execute Command    sysbus ReadDoubleWord ${address}
    Execute Command    emulation RunFor "0.100"
    ${after}=    Execute Command    sysbus ReadDoubleWord ${address}
    ${elapsed}=    Evaluate    (int($after.strip(), 0) - int($before.strip(), 0)) & 0xFFFFFFFF
    Log    Millisecond counter advanced by ${elapsed}
    Should Be True    95 <= ${elapsed} <= 105

Request Should Be Approved By Choosing The Host Code On The Secure Element
    Request Should Be Pending    ${FIELDS_A}
    LED State Should Be    True
    Choose Code On Secure Element    ${FIELDS_A}
    Wait For Line On Uart    ^APPROVED3 ${FIELDS_A} ${COUNT} ${SIGNATURE}$    treatAsRegex=true
    LED State Should Be    False
    Send Command And Expect    STATUS    READY

Approval Should Verify With The Device Public Key
    ${target}=    Evaluate    "x" * 32
    ${fields}=    Set Variable    ${ID_A} ${DIGEST_A} ${target} 9007199254740991
    ${public_key}=    Read Device Public Key
    Request Should Be Pending    ${fields}
    Choose Code On Secure Element    ${fields}
    ${line}=    Wait For Line On Uart    ^APPROVED3 ${fields} 1 ${SIGNATURE}$    treatAsRegex=true
    ${signature}=    Evaluate    $line.Line.split(" ")[-1]
    ${result}=    Run Process
    ...    %{SIGNER_HOST_PYTHON=python3}    ${CURDIR}/verify_signature.py
    ...    ${public_key}    ${ID_A}    ${DIGEST_A}    ${target}    9007199254740991    1
    ...    ${signature}
    Log    ${result.stderr}
    Should Be Equal As Integers    ${result.rc}    0
    Should Be Equal As Strings    ${result.stdout.strip()}    SIGNATURE OK

First Boot Should Generate A Key That Survives Reset
    ${first}=    Read Device Public Key
    Power Cycle
    Wait For Line On Uart    ^INFO KEY_LOADED$    treatAsRegex=true
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true
    ${second}=    Read Device Public Key
    Should Be Equal As Strings    ${first}    ${second}
    # The key is in the secure element's flash, not in the signer MCU's.
    Secure Element Flash Word Should Be    ${KEYSTORE}    0x59454B53
    ${magic}=    Execute Command    sysbus ReadDoubleWord ${KEYSTORE}
    Should Be Equal As Integers    ${magic.strip()}    0xFFFFFFFF

Corrupted Key Record Should Block Signing And Not Be Replaced
    Read Device Public Key
    Execute Command    pause
    # Flip every bit of one byte of the stored seed in the secure element's
    # flash. (Writing a fixed value did nothing when the random seed already
    # held it: one run in 256 failed.)
    ${stored}=    On Secure Element    sysbus ReadByte 0x0800C010
    ${flipped}=    Evaluate    int($stored.strip(), 0) ^ 0xFF
    On Secure Element    sysbus WriteByte 0x0800C010 ${flipped}
    Power Cycle
    Wait For Line On Uart    ^WARN KEY_CORRUPT$    treatAsRegex=true
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true
    Send Command And Expect    PUBKEY    ERR NO_KEY
    Send Command And Expect    REQUEST3 ${FIELDS_A}    ERR NO_KEY
    LED State Should Be    False
    Send Command And Expect    STATUS    READY
    # The record is kept for inspection, not silently regenerated.
    Secure Element Flash Word Should Be    ${KEYSTORE}    0x59454B53
    ${byte}=    On Secure Element    sysbus ReadByte 0x0800C010
    Should Be Equal As Integers    ${byte.strip()}    ${flipped}

Locked Secure Element Should Refuse Requests
    # Prepare Signer leaves the secure element asking for a new PIN.
    Send Command And Expect    REQUEST3 ${FIELDS_A}    ERR LOCKED
    LED State Should Be    False
    Send Command And Expect    STATUS    READY
    Secure Element Display Should Show    SET A PIN    ${EMPTY}    PIN: 0 _ _ _ _ _
    ...    ${EMPTY}    ${EMPTY}    ${EMPTY}    TURN: CHANGE DIGIT    PRESS: NEXT DIGIT

Idle Secure Element Should Ask For The PIN Again
    # Unlocked, then five minutes without a turn, a press or an approval.
    Unlock Secure Element
    Advance Secure Element Clock    299000
    Secure Element Display Should Show    SIGNER LAB    ${EMPTY}    READY    ${EMPTY}    UNLOCKED
    ...    ${EMPTY}    ${EMPTY}    PRESS: MENU
    Advance Secure Element Clock    1000
    PIN Entry Should Show    ENTER PIN    PIN: 0 _ _ _ _ _    LOCKED AFTER 5 MIN    10 TRIES LEFT
    Send Command And Expect    REQUEST3 ${FIELDS_A}    ERR LOCKED
    Enter PIN On Secure Element    ${TEST_PIN}
    Secure Element Should Become Unlocked
    Request Should Be Pending    ${FIELDS_A}

Activity Should Keep The Secure Element Unlocked
    Unlock Secure Element
    Advance Secure Element Clock    299000
    Turn Encoder Clockwise
    Advance Secure Element Clock    299000
    Secure Element Display Should Show    SIGNER LAB    ${EMPTY}    READY    ${EMPTY}    UNLOCKED
    ...    ${EMPTY}    ${EMPTY}    PRESS: MENU
    # An approval that times out counts as activity too.
    Request Should Be Pending    ${FIELDS_A}
    Advance Secure Element Clock    30000
    Wait For Line On Uart    ^TIMEOUT3 ${FIELDS_A}$    treatAsRegex=true
    Advance Secure Element Clock    299000
    Request Should Be Pending    ${FIELDS_B}

Wrong Code Should Reject The Request
    Request Should Be Pending    ${FIELDS_A}
    Choose Code On Secure Element    ${FIELDS_A}    correct=${False}
    Wait For Line On Uart    ^REJECTED3 ${FIELDS_A}$    treatAsRegex=true
    LED State Should Be    False
    Secure Element Display Should Show    REJECTED    ${EMPTY}    WRONG CODE
    Send Command And Expect    COUNTER    COUNTER 0
    Secure Element Flash Word Should Be    0x08008000    0xFFFFFFFF

Display Failure During An Approval Should Reject The Request
    # Found by fuzz_ui: a marker the screen cannot show must not choose.
    Request Should Be Pending    ${FIELDS_A}
    # The display stops answering: removed, and the I2C controller reset
    # (Renode keeps talking to the last device until then).
    On Secure Element    sysbus.i2c1 Unregister sysbus.i2c1.oled
    On Secure Element    sysbus.i2c1 Reset
    Turn Encoder Clockwise
    # Each I2C transfer to the missing display waits for its timeout.
    Wait For Line On Uart    ^REJECTED3 ${FIELDS_A}$    treatAsRegex=true    timeout=20
    LED State Should Be    False
    Send Command And Expect    COUNTER    COUNTER 0

Pending Request Should Reject Replacement And Allow Cancellation
    Request Should Be Pending    ${FIELDS_A}
    Send Command And Expect    REQUEST3 ${FIELDS_B}    ERR BUSY
    Send Command And Expect    LED OFF    ERR BUSY
    LED State Should Be    True
    Send Command And Expect    CANCEL    CANCELLED3 ${FIELDS_A}
    LED State Should Be    False
    Send Command And Expect    STATUS    READY
    Send Command And Expect    CANCEL    ERR NO_PENDING_REQUEST

Second Request Must Not Replace Pending Fields
    Request Should Be Pending    ${FIELDS_A}
    Send Command And Expect    REQUEST3 ${FIELDS_B}    ERR BUSY
    Choose Code On Secure Element    ${FIELDS_A}
    Wait For Line On Uart    ^APPROVED3 ${FIELDS_A} ${COUNT} ${SIGNATURE}$    treatAsRegex=true

New Request After Cancellation Should Use New Fields
    Request Should Be Pending    ${FIELDS_A}
    Send Command And Expect    CANCEL    CANCELLED3 ${FIELDS_A}
    Request Should Be Pending    ${FIELDS_B}
    Choose Code On Secure Element    ${FIELDS_B}
    Wait For Line On Uart    ^APPROVED3 ${FIELDS_B} ${COUNT} ${SIGNATURE}$    treatAsRegex=true

Request Should Timeout Without A Choice
    Request Should Be Pending    ${FIELDS_A}
    Wait For Line On Uart    ^TIMEOUT3 ${FIELDS_A}$    timeout=${APPROVAL_WAIT}    treatAsRegex=true
    LED State Should Be    False
    Send Command And Expect    STATUS    READY

Malformed Requests Should Be Rejected
    Send Command And Expect    REQUEST3    ERR INVALID_REQUEST
    Send Command And Expect    REQUEST3 ABC ${DIGEST_A} staging 1800000000    ERR INVALID_REQUEST
    Send Command And Expect    REQUEST3 ${ID_A} abc staging 1800000000    ERR INVALID_REQUEST
    ${upper}=    Evaluate    "A" * 64
    Send Command And Expect    REQUEST3 ${ID_A} ${upper} staging 1800000000    ERR INVALID_REQUEST
    Send Command And Expect    REQUEST3 ${ID_A} ${DIGEST_A} _staging 1800000000    ERR INVALID_REQUEST
    Send Command And Expect    REQUEST3 ${ID_A} ${DIGEST_A} staging 01800000000    ERR INVALID_REQUEST
    Send Command And Expect    REQUEST3 ${ID_A} ${DIGEST_A} staging 9007199254740992    ERR INVALID_REQUEST
    Send Command And Expect    REQUEST3 ${FIELDS_A} extra    ERR INVALID_REQUEST
    Send Command And Expect    REQUEST3 ${ID_A} ${DIGEST_A} staging    ERR INVALID_REQUEST
    LED State Should Be    False
    Send Command And Expect    PING    PONG

Request Length Limits Should Preserve Parser Recovery
    ${command}=    Evaluate    "REQUEST3 " + "x" * 246
    Send Command And Expect    ${command}    ERR INVALID_REQUEST
    ${command}=    Evaluate    "REQUEST3 " + "x" * 247
    Send Command And Expect    ${command}    ERR COMMAND_TOO_LONG
    Send Command And Expect    PING    PONG

Command Sent While The Outcome Arrives Should Not Be Lost
    Request Should Be Pending    ${FIELDS_A}
    Choose Code On Secure Element    ${FIELDS_A}
    # The secure element signs and sends the outcome while the signer MCU
    # also receives this command.
    Write Line To Uart    PING    waitForEcho=false
    Wait For Line On Uart    ^APPROVED3 ${FIELDS_A} ${COUNT} ${SIGNATURE}$    treatAsRegex=true
    Wait For Line On Uart    ^PONG$    treatAsRegex=true

Watchdog Should Not Reset An Idle Device
    Execute Command    emulation RunFor "6.0"
    Send Command And Expect    PING    PONG

Fault Should Be Reported And Recovered By Watchdog
    # Place a permanently undefined Thumb instruction (UDF #0) in RAM and jump to it.
    Execute Command    pause
    Execute Command    sysbus WriteWord 0x2001F000 0xDE00
    Execute Command    cpu PC 0x2001F000
    Start Emulation
    Wait For Line On Uart    ^FAULT pc=2001f000 .*$    treatAsRegex=true
    Wait For Line On Uart    ^Signer firmware started$    timeout=6    treatAsRegex=true
    Send Command And Expect    PING    PONG

Counter Should Increase Once Per Approval And Survive Reset
    Send Command And Expect    COUNTER    COUNTER 0
    ${first}=    Approve Request    ${FIELDS_A}
    Should Be Equal As Integers    ${first}    1
    ${second}=    Approve Request    ${FIELDS_B}
    Should Be Equal As Integers    ${second}    2
    Send Command And Expect    COUNTER    COUNTER 2
    Power Cycle
    Wait For Line On Uart    ^INFO COUNTER 2$    treatAsRegex=true
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true
    ${third}=    Approve Request    ${FIELDS_A}
    Should Be Equal As Integers    ${third}    3
    # Log entries: (1, ~1), (2, ~2), (3, ~3) at the start of sector 2.
    Secure Element Flash Word Should Be    0x08008000    1
    Secure Element Flash Word Should Be    0x08008004    0xFFFFFFFE
    Secure Element Flash Word Should Be    0x08008010    3

Cancelled And Timed Out Requests Should Not Use The Counter
    Request Should Be Pending    ${FIELDS_A}
    Send Command And Expect    CANCEL    CANCELLED3 ${FIELDS_A}
    Request Should Be Pending    ${FIELDS_B}
    Wait For Line On Uart    ^TIMEOUT3 ${FIELDS_B}$    timeout=${APPROVAL_WAIT}    treatAsRegex=true
    Send Command And Expect    COUNTER    COUNTER 0
    Secure Element Flash Word Should Be    0x08008000    0xFFFFFFFF

Full Counter Sector Should Continue In The Other Sector
    # 16 KB / 8 bytes = 2048 entries: sector 2 is completely full.
    ${image}=    Make Counter Log    1    2048
    Restart With Counter Log    ${image}    2048
    ${counter}=    Approve Request    ${FIELDS_A}
    Should Be Equal As Integers    ${counter}    2049
    Secure Element Flash Word Should Be    0x08010000    2049
    Secure Element Flash Word Should Be    0x08010004    0xFFFFF7FE
    Power Cycle
    Wait For Line On Uart    ^INFO COUNTER 2049$    treatAsRegex=true
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true

Torn Counter Entry Should Be Ignored And Skipped
    # Entries 1..2, then an entry with a wrong complement (interrupted write).
    ${image}=    Make Counter Log    1    2    torn
    Restart With Counter Log    ${image}    2
    ${counter}=    Approve Request    ${FIELDS_A}
    Should Be Equal As Integers    ${counter}    3
    # Written after the torn slot, never on top of it.
    Secure Element Flash Word Should Be    0x08008010    0x7FFFFFFF
    Secure Element Flash Word Should Be    0x08008018    3

Firmware Update Commands Should Validate Their Input
    Send Command And Expect    FWINFO    FWINFO slot=A version=1 min=1 pending=none
    Send Command And Expect    FWDATA 0 00000000    ERR NO_TRANSFER
    Send Command And Expect    FWEND    ERR NO_TRANSFER
    Send Command And Expect    FWBEGIN 6    ERR INVALID_SIZE
    Send Command And Expect    FWBEGIN 512    ERR INVALID_SIZE
    Send Command And Expect    FWBEGIN 131076    ERR INVALID_SIZE
    Send Command And Expect    FWBEGIN 0600    ERR INVALID_SIZE
    Send Command And Expect    FWBEGIN 1024    FWREADY slot=B
    Send Command And Expect    FWDATA 4 00000000    ERR BAD_OFFSET
    Send Command And Expect    FWDATA 0 000000    ERR BAD_DATA
    Send Command And Expect    FWDATA 0 0000000g    ERR BAD_DATA
    Send Command And Expect    FWDATA 0 00000000    FWOK 4
    Send Command And Expect    FWEND    ERR INCOMPLETE
    # No approvals while a transfer is open.
    Send Command And Expect    REQUEST3 ${FIELDS_A}    ERR BUSY
    Send Command And Expect    FWABORT    FWABORTED
    Request Should Be Pending    ${FIELDS_A}
    Send Command And Expect    FWBEGIN 1024    ERR BUSY
    Send Command And Expect    REBOOT    ERR BUSY
    Send Command And Expect    CANCEL    CANCELLED3 ${FIELDS_A}

Garbage Image Should Not Be Staged
    Send Command And Expect    FWBEGIN 1024    FWREADY slot=B
    FOR    ${offset}    IN RANGE    0    1024    96
        ${length}=    Evaluate    min(96, 1024 - ${offset})
        ${data}=    Evaluate    "ab" * ${length}
        ${next}=    Evaluate    ${offset} + ${length}
        Send Command And Expect    FWDATA ${offset} ${data}    FWOK ${next}
    END
    Send Command And Expect    FWEND    ERR IMAGE BAD_HEADER
    Send Command And Expect    FWINFO    FWINFO slot=A version=1 min=1 pending=none

Reset During An Update Should Keep The Running Firmware
    Send Command And Expect    FWBEGIN 26656    FWREADY slot=B
    Send Command And Expect    FWDATA 0 5346574901000000    FWOK 8
    # Power loss in the middle of the transfer.
    Execute Command    machine Reset
    Start Emulation
    Wait For Line On Uart    ^BOOT SLOT A OK version=1$    treatAsRegex=true
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true
    Send Command And Expect    FWINFO    FWINFO slot=A version=1 min=1 pending=none
    Send Command And Expect    FWEND    ERR NO_TRANSFER

Secure Element Asks For A New PIN After Start
    ${on}=    On Secure Element    sysbus.i2c1.oled DisplayOn
    Should Contain    ${on}    True
    PIN Entry Should Show    SET A PIN    PIN: 0 _ _ _ _ _

Encoder Changes And Accepts PIN Digits
    Turn Encoder Clockwise    3
    PIN Entry Should Show    SET A PIN    PIN: 3 _ _ _ _ _
    Turn Encoder Counterclockwise
    PIN Entry Should Show    SET A PIN    PIN: 2 _ _ _ _ _
    Press Encoder
    PIN Entry Should Show    SET A PIN    PIN: * 0 _ _ _ _
    Turn Encoder Counterclockwise
    PIN Entry Should Show    SET A PIN    PIN: * 9 _ _ _ _

PIN Is Set Twice With The Encoder And Asked After A Power Cycle
    Enter PIN On Secure Element    135790
    PIN Entry Should Show    REPEAT THE PIN    PIN: 0 _ _ _ _ _
    Enter PIN On Secure Element    135790
    Secure Element Should Become Unlocked
    Power Cycle Until Signer Started
    PIN Entry Should Show    ENTER PIN    PIN: 0 _ _ _ _ _    tries=10 TRIES LEFT
    Enter PIN On Secure Element    135790
    Secure Element Should Become Unlocked

Different PINs Are Not Set
    Enter PIN On Secure Element    111111
    Enter PIN On Secure Element    222222
    PIN Entry Should Show    SET A PIN    PIN: 0 _ _ _ _ _    notice=PINS DIFFER
    Secure Element Flash Word Should Be    0x08020000    0xFFFFFFFF

Wrong PIN Is Counted Before A Power Cycle Can Undo It
    Set PIN On Secure Element    246802
    Power Cycle Until Signer Started
    Enter PIN On Secure Element    000000
    Wait Until Keyword Succeeds    100x    0s    Run Then Check PIN Entry
    ...    ENTER PIN    PIN: 0 _ _ _ _ _    notice=WRONG PIN    tries=9 TRIES LEFT
    Power Cycle Until Signer Started
    PIN Entry Should Show    ENTER PIN    PIN: 0 _ _ _ _ _    tries=9 TRIES LEFT
    Enter PIN On Secure Element    246802
    Secure Element Should Become Unlocked
    Power Cycle Until Signer Started
    PIN Entry Should Show    ENTER PIN    PIN: 0 _ _ _ _ _    tries=10 TRIES LEFT

Ten Wrong PINs Erase The Key
    Set PIN On Secure Element    246802
    ${key}=    On Secure Element    sysbus ReadDoubleWord 0x0800C010
    Power Cycle Until Signer Started
    FOR    ${attempt}    IN RANGE    1    10
        ${left}=    Evaluate    10 - ${attempt}
        ${tries}=    Set Variable If    ${left} == 1    1 TRY LEFT    ${left} TRIES LEFT
        Enter PIN On Secure Element    000000
        Wait Until Keyword Succeeds    100x    0s    Run Then Check PIN Entry
        ...    ENTER PIN    PIN: 0 _ _ _ _ _    notice=WRONG PIN    tries=${tries}
    END
    Enter PIN On Secure Element    000000
    # The secure element erases the key and the PIN and restarts: it
    # generates a new key and asks for a new PIN.
    Wait Until Keyword Succeeds    100x    0s    Run Then Check PIN Entry
    ...    SET A PIN    PIN: 0 _ _ _ _ _
    ${new_key}=    On Secure Element    sysbus ReadDoubleWord 0x0800C010
    Should Not Be Equal    ${key.strip()}    ${new_key.strip()}
    Secure Element Flash Word Should Be    0x08020000    0xFFFFFFFF

Backup Shares Should Restore The Key On A New Secure Element
    # v0.16: a 2-of-3 backup on the display, then a blank key store (a
    # replacement chip) restored from two of the shares.
    Unlock Secure Element
    ${original}=    Read Device Public Key
    ${first}=    Approve Request    ${FIELDS_A}
    Open Secure Element Menu Item    1
    @{shares}=    Read Backup Shares    3    2
    Secure Element Display Should Show    BACKUP DONE    ${EMPTY}    KEEP SHARES APART
    Backup Shares Should Give Key    ${original}    @{shares}
    Execute Command    pause
    On Secure Element    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-16k.bin ${KEYSTORE}
    Power Cycle
    Wait For Line On Uart    ^INFO KEY_GENERATED$    treatAsRegex=true
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true
    ${fresh}=    Read Device Public Key
    Should Not Be Equal    ${fresh}    ${original}
    Unlock Secure Element
    Open Secure Element Menu Item    3
    Secure Element Display Should Show    RESTORE: SHARE 1    0___ ____ ____ ____
    ...    ____ ____ ____ ____    ____ ____ ____ ____    ____ ____ ____ ____    ____ ____ __
    ...    ${EMPTY}    PRESS: NEXT DIGIT
    Type Share On Secure Element    ${shares}[2]
    Type Share On Secure Element    ${shares}[0]
    ${start}=    Evaluate    " ".join(textwrap.wrap("${original}"[:16].upper(), 4))
    ...    modules=textwrap
    Secure Element Display Should Show    RESTORED KEY    PUBLIC KEY STARTS:    ${start}
    ...    ${EMPTY}    ${SPACE}SAVE    >CANCEL    ${EMPTY}    PRESS: CHOOSE
    Turn Encoder Clockwise
    Press Encoder
    Wait Until Keyword Succeeds    50x    0s    Run Then Check Secure Element Display
    ...    KEY RESTORED    ${EMPTY}    RESTART THE DEVICE
    Send Command And Expect    REQUEST3 ${FIELDS_B}    ERR LOCKED
    Power Cycle
    Wait For Line On Uart    ^INFO KEY_LOADED$    treatAsRegex=true
    Wait For Line On Uart    ^INFO COUNTER 16777216$    treatAsRegex=true
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true
    ${restored}=    Read Device Public Key
    Should Be Equal    ${restored}    ${original}
    ${next}=    Approve Request    ${FIELDS_B}
    Should Be Equal As Integers    ${next}    16777217

Mistyped Share Should Be Refused And The Key Kept
    Unlock Secure Element
    ${original}=    Read Device Public Key
    Open Secure Element Menu Item    2
    @{shares}=    Read Backup Shares    5    3
    Open Secure Element Menu Item    3
    ${typo}=    Evaluate    $shares[1][:7] + ("0" if $shares[1][7] != "0" else "1") + $shares[1][8:]
    Type Share On Secure Element    ${typo}
    @{lines}=    Secure Element Display Text
    Should Be Equal As Strings    ${lines}[0]    RESTORE: SHARE 1
    Should Be Equal As Strings    ${lines}[6]    BAD SHARE, AGAIN
    # Nobody finishes the restore: the idle lock ends it, nothing changed.
    Advance Secure Element Clock    300000
    PIN Entry Should Show    ENTER PIN    PIN: 0 _ _ _ _ _    LOCKED AFTER 5 MIN    10 TRIES LEFT
    Power Cycle Until Signer Started
    ${after}=    Read Device Public Key
    Should Be Equal    ${after}    ${original}

Requests Should Wait While The Menu Is Open
    Unlock Secure Element
    Press Encoder
    Run Then Check Secure Element Display    MENU    ${EMPTY}    >BACK    ${SPACE}BACKUP 2 OF 3
    ...    ${SPACE}BACKUP 3 OF 5    ${SPACE}RESTORE KEY    ${EMPTY}    PRESS: CHOOSE
    Send Command And Expect    REQUEST3 ${FIELDS_A}    ERR BUSY
    Press Encoder
    Run Then Check Secure Element Display    SIGNER LAB    ${EMPTY}    READY    ${EMPTY}
    ...    UNLOCKED    ${EMPTY}    ${EMPTY}    PRESS: MENU
    Request Should Be Pending    ${FIELDS_A}

Pending Request Should Be Shown On The Secure Element
    Request Should Be Pending    ${FIELDS_B}
    # Checks the request and the codes, then chooses the host's code.
    Choose Code On Secure Element    ${FIELDS_B}
    Wait For Line On Uart    ^APPROVED3 ${FIELDS_B} 1 ${SIGNATURE}$    treatAsRegex=true
    Secure Element Display Should Show    APPROVED    ${EMPTY}    COUNTER 1

Long Target Should Wrap On The Secure Element Display
    ${target}=    Set Variable    abcdefghijklmnopqrstuvwxyz_01-23
    ${digest}=    Set Variable    0123456789abcdef00000000000000000000000000000000fedcba9876543210
    ${fields}=    Set Variable    ${ID_A} ${digest} ${target} 1800000000
    Request Should Be Pending    ${fields}
    @{lines}=    Secure Element Display Text
    Should Be Equal    ${lines}[0]    APPROVE ID AAAAAAAA
    Should Be Equal    ${lines}[2]    ABCDEFGHIJKLMNOPQRSTU
    Should Be Equal    ${lines}[3]    VWXYZ_01-23
    Should Be Equal    ${lines}[5]    0123 4567 89AB CDEF
    Should Be Equal    ${lines}[6]    FEDC BA98 7654 3210
    Send Command And Expect    CANCEL    CANCELLED3 ${fields}

Cancelled And Timed Out Requests Should Be Shown
    Request Should Be Pending    ${FIELDS_A}
    Send Command And Expect    CANCEL    CANCELLED3 ${FIELDS_A}
    Secure Element Display Should Show    CANCELLED
    Request Should Be Pending    ${FIELDS_B}
    Wait For Line On Uart    ^TIMEOUT3 ${FIELDS_B}$    treatAsRegex=true    timeout=${APPROVAL_WAIT}
    Secure Element Display Should Show    TIMED OUT

Invalid Request Should Not Reach The Secure Element
    Send Command And Expect    REQUEST3 ${ID_A} ${DIGEST_A} BAD 1800000000    ERR INVALID_REQUEST
    PIN Entry Should Show    SET A PIN    PIN: 0 _ _ _ _ _

Secure Element Without Display Should Refuse Requests
    # Unlocked by entering the PIN blind, but it cannot show a request:
    # nothing may be approved that the person cannot see (threat T5).
    On Secure Element    sysbus.i2c1 Unregister sysbus.i2c1.oled
    Power Cycle Until Signer Started
    Enter PIN On Secure Element    ${TEST_PIN}
    Enter PIN On Secure Element    ${TEST_PIN}
    Execute Command    emulation RunFor "10"
    Send Command And Expect    REQUEST3 ${FIELDS_A}    ERR DISPLAY_FAILURE
    Send Command And Expect    STATUS    READY
    LED State Should Be    False

Signer Without Secure Element Should Refuse To Sign
    [Setup]    Prepare Signer Without Secure Element
    Send Command And Expect    PUBKEY    ERR NO_KEY
    Send Command And Expect    REQUEST3 ${FIELDS_A}    ERR NO_KEY
    Send Command And Expect    COUNTER    COUNTER 0
    Send Command And Expect    PING    PONG

Signer MCU Flash Should Never Hold Key Or Counter
    ${counter}=    Approve Request    ${FIELDS_A}
    Should Be Equal As Integers    ${counter}    1
    FOR    ${address}    IN    0x08008000    0x0800C000    0x0800C010    0x08010000
        ${word}=    Execute Command    sysbus ReadDoubleWord ${address}
        Should Be Equal As Integers    ${word.strip()}    0xFFFFFFFF
    END
    Secure Element Flash Word Should Be    0x08008000    1

Secure Element Reset Should Not Reuse A Counter Value
    ${first}=    Approve Request    ${FIELDS_A}
    # Only the secure element restarts (and asks for the PIN again); the signer MCU keeps running.
    Execute Command    pause
    On Secure Element    machine Reset
    Execute Command    emulation RunFor "0.200"
    ${second}=    Approve Request    ${FIELDS_B}
    Should Be True    ${second} > ${first}
