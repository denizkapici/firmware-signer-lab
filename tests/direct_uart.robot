*** Settings ***
Documentation     End to end: host CLI <-> PTY <-> simulated firmware.
Resource          ${RENODEKEYWORDS}
Resource          secure_element.resource
Library           Process
Library           OperatingSystem
Suite Setup       Setup
Suite Teardown    Teardown
Test Setup        Prepare Direct UART
Test Teardown     Cleanup Direct UART
Test Timeout      90 seconds

*** Variables ***
${PTY_DIR}        ${EMPTY}
${HOST_DIR}       ${CURDIR}/../host
${FIRMWARE}       ${CURDIR}/../firmware/build/signer.bin

*** Keywords ***
Prepare Direct UART
    ${directory}=    Evaluate    tempfile.mkdtemp(prefix="signer-direct-")    modules=tempfile
    Set Test Variable    ${PTY_DIR}    ${directory}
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
    Connect Secure Element
    Execute Command    emulation CreateUartPtyTerminal "direct_uart" "${PTY_DIR}/uart"
    Execute Command    connector Connect sysbus.uart4 direct_uart
    Execute Command    emulation RunFor "0.010"
    # Wait until the bootloader has started the application: commands sent
    # while the bootloader verifies the image would be lost.
    Create Terminal Tester    sysbus.uart4    timeout=10    machine=SignerLab    defaultPauseEmulation=true
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true
    Enroll Device
    ${binary}=    Get Binary File    ${FIRMWARE}
    ${digest}=    Evaluate    hashlib.sha256($binary).hexdigest()    modules=hashlib
    Set Test Variable    ${FILE_DIGEST}    ${digest}

Enroll Device
    ${process}=    Start Process
    ...    %{SIGNER_HOST_PYTHON=python3}    -m    signer_lab    enroll
    ...    --port    ${PTY_DIR}/uart    --key-out    ${PTY_DIR}/device.hex
    ...    env:PYTHONPATH=${HOST_DIR}
    ...    stdout=${PTY_DIR}/enroll.stdout    stderr=${PTY_DIR}/enroll.stderr
    FOR    ${index}    IN RANGE    100
        Execute Command    emulation RunFor "0.020"
        ${running}=    Is Process Running    ${process}
        IF    not ${running}    BREAK
        Sleep    20 milliseconds
    END
    ${result}=    Wait For Process    ${process}    timeout=5 seconds    on_timeout=kill
    Log    ${result.stdout}
    Log    ${result.stderr}
    Should Be Equal As Integers    ${result.rc}    0
    Should Contain    ${result.stdout}    ENROLLED ED25519-SHA256-
    File Should Exist    ${PTY_DIR}/device.hex

Run Signer CLI While Emulating
    [Arguments]    @{arguments}
    ${result}=    Run While Emulating    -m    signer_lab    @{arguments}
    RETURN    ${result}

Run While Emulating
    [Documentation]    Run host Python while the simulated device keeps running.
    [Arguments]    @{arguments}
    ${process}=    Start Process
    ...    %{SIGNER_HOST_PYTHON=python3}    @{arguments}
    ...    env:PYTHONPATH=${HOST_DIR}
    ...    stdout=${PTY_DIR}/cli.stdout    stderr=${PTY_DIR}/cli.stderr
    FOR    ${index}    IN RANGE    6000
        Execute Command    emulation RunFor "0.020"
        ${running}=    Is Process Running    ${process}
        IF    not ${running}    BREAK
        Sleep    5 milliseconds
    END
    ${result}=    Wait For Process    ${process}    timeout=5 seconds    on_timeout=kill
    Log    ${result.stdout}
    Log    ${result.stderr}
    RETURN    ${result}

Sign Image
    [Arguments]    ${binary}    ${slot}    ${version}    ${out}
    ${result}=    Run Signer CLI    firmware    sign    ${binary}    --slot    ${slot}
    ...    --key    %{FIRMWARE_SIGNING_KEY=${CURDIR}/../firmware/build/dev-firmware-signing.key}
    ...    --version    ${version}    --out    ${out}
    Should Be Equal As Integers    ${result.rc}    0    ${result.stderr}

Update Firmware
    [Arguments]    ${slot_a}    ${slot_b}
    ${result}=    Run Signer CLI While Emulating    firmware    update
    ...    --port    ${PTY_DIR}/uart    --slot-a    ${slot_a}    --slot-b    ${slot_b}
    ...    --public-key-file    ${CURDIR}/../firmware/build/firmware-public-key.hex
    ...    --timeout    60
    RETURN    ${result}

Run Signer CLI
    [Arguments]    @{arguments}
    ${result}=    Run Process
    ...    %{SIGNER_HOST_PYTHON=python3}    -m    signer_lab    @{arguments}
    ...    env:PYTHONPATH=${HOST_DIR}    timeout=20 seconds    on_timeout=kill
    Log    ${result.stdout}
    Log    ${result.stderr}
    RETURN    ${result}

Start Approval
    [Arguments]    ${request_id}
    Set Test Variable    ${ACTIVE_ID}    ${request_id}
    Unlock Secure Element
    ${process}=    Start Process
    ...    %{SIGNER_HOST_PYTHON=python3}    -m    signer_lab    approve    ${FIRMWARE}
    ...    --port    ${PTY_DIR}/uart
    ...    --database    ${PTY_DIR}/approvals.sqlite3
    ...    --target    staging
    ...    --request-id    ${request_id}
    ...    --timeout    60
    ...    --receipt-out    ${PTY_DIR}/approval.json
    ...    --public-key-file    ${PTY_DIR}/device.hex
    ...    env:PYTHONPATH=${HOST_DIR}
    ...    stdout=${PTY_DIR}/client.stdout
    ...    stderr=${PTY_DIR}/client.stderr
    Set Test Variable    ${CLIENT_PROCESS}    ${process}
    Wait Until Keyword Succeeds    10 seconds    50 milliseconds    Client Has Sent Request
    Advance Until Pending

Client Has Sent Request
    ${output}=    Get File    ${PTY_DIR}/client.stdout
    Should Contain    ${output}    Sent: REQUEST3 ${ACTIVE_ID} ${FILE_DIGEST} staging

Sent Request Fields
    [Documentation]    The fields of the REQUEST3 line the host client sent.
    ${output}=    Get File    ${PTY_DIR}/client.stdout
    ${fields}=    Evaluate    re.search(r"Sent: REQUEST3 (.*)", $output).group(1).strip()
    ...    modules=re
    RETURN    ${fields}

Client Should Print The Code
    [Documentation]    The host prints the code the secure element expects.
    [Arguments]    ${fields}
    @{parts}=    Split String    ${fields}
    ${code}=    Run Process    %{SIGNER_HOST_PYTHON=python3}    ${CURDIR}/oled.py
    ...    code    @{parts}
    ${output}=    Get File    ${PTY_DIR}/client.stdout
    Should Contain    ${output}    CODE ${code.stdout.strip()}

Advance Until Pending
    FOR    ${index}    IN RANGE    40
        Execute Command    emulation RunFor "0.050"
        Sleep    20 milliseconds
        ${output}=    Get File    ${PTY_DIR}/client.stdout
        ${pending}=    Run Keyword And Return Status
        ...    Should Contain    ${output}    PENDING: choose the code on the device.
        IF    ${pending}    RETURN
    END
    Fail    Host client did not receive PENDING3.

Run CLI With Device
    [Documentation]    Runs the host CLI against the simulated device.
    [Arguments]    @{arguments}
    ${process}=    Start Process
    ...    %{SIGNER_HOST_PYTHON=python3}    -m    signer_lab    @{arguments}
    ...    env:PYTHONPATH=${HOST_DIR}
    ...    stdout=${PTY_DIR}/cli.stdout    stderr=${PTY_DIR}/cli.stderr
    FOR    ${index}    IN RANGE    200
        Execute Command    emulation RunFor "0.020"
        ${running}=    Is Process Running    ${process}
        IF    not ${running}    BREAK
        Sleep    20 milliseconds
    END
    ${result}=    Wait For Process    ${process}    timeout=5 seconds    on_timeout=kill
    Log    ${result.stdout}
    Log    ${result.stderr}
    RETURN    ${result}

Cleanup Direct UART
    Run Keyword And Continue On Failure    Terminate All Processes    kill=True
    Run Keyword And Continue On Failure    Test Teardown
    Run Keyword And Continue On Failure    Reset Emulation
    IF    $PTY_DIR != ""
        Remove Directory    ${PTY_DIR}    recursive=True
    END

*** Test Cases ***
Approval Should Produce A Receipt That Is Accepted Only Once
    ${id}=    Evaluate    "a" * 32
    Remove File    ${CURDIR}/../firmware/build/approval-receipt.json
    Remove File    ${CURDIR}/../firmware/build/device-public-key.hex
    Start Approval    ${id}
    ${fields}=    Sent Request Fields
    Client Should Print The Code    ${fields}
    Choose Code On Secure Element    ${fields}
    Execute Command    emulation RunFor "1.000"
    ${result}=    Wait For Process    ${CLIENT_PROCESS}    timeout=10 seconds    on_timeout=kill
    Log    ${result.stdout}
    Log    ${result.stderr}
    Should Be Equal As Integers    ${result.rc}    0
    Should Be Empty    ${result.stderr}
    Should Contain    ${result.stdout}    ACCEPTED3 ${id} ${FILE_DIGEST} staging counter=1
    Should Contain    ${result.stdout}    verified with ED25519-SHA256-
    File Should Exist    ${PTY_DIR}/approval.json

    # Remove the simulated device: everything below is host-only.
    Reset Emulation

    ${verify}=    Run Signer CLI    verify    ${FIRMWARE}
    ...    --receipt    ${PTY_DIR}/approval.json    --target    staging
    ...    --public-key-file    ${PTY_DIR}/device.hex
    Should Be Equal As Integers    ${verify.rc}    0
    Should Contain    ${verify.stdout}    VALID ${id} ${FILE_DIGEST} staging

    ${replay}=    Run Signer CLI    accept    ${FIRMWARE}
    ...    --receipt    ${PTY_DIR}/approval.json
    ...    --database    ${PTY_DIR}/approvals.sqlite3
    ...    --target    staging    --public-key-file    ${PTY_DIR}/device.hex
    Should Be Equal As Integers    ${replay.rc}    1
    Should Contain    ${replay.stderr}    already consumed
    Should Not Contain    ${replay.stdout}    ACCEPTED3

    Copy File    ${PTY_DIR}/approval.json    ${CURDIR}/../firmware/build/approval-receipt.json
    Copy File    ${PTY_DIR}/device.hex    ${CURDIR}/../firmware/build/device-public-key.hex

Firmware Timeout Should Not Consume Approval
    [Timeout]    180 seconds
    ${id}=    Evaluate    "b" * 32
    Start Approval    ${id}
    # The secure element gives up after 30 s without a choice.
    Execute Command    emulation RunFor "30.500"
    ${result}=    Wait For Process    ${CLIENT_PROCESS}    timeout=10 seconds    on_timeout=kill
    Log    ${result.stdout}
    Log    ${result.stderr}
    Should Be Equal As Integers    ${result.rc}    2
    Should Be Empty    ${result.stderr}
    Should Contain    ${result.stdout}    NOT ACCEPTED: TIMEOUT3
    Should Not Contain    ${result.stdout}    ACCEPTED3 ${id}
    File Should Not Exist    ${PTY_DIR}/approval.json

    ${check}=    Run Process
    ...    %{SIGNER_HOST_PYTHON=python3}
    ...    ${CURDIR}/check_pending_approval.py
    ...    ${PTY_DIR}/approvals.sqlite3
    Should Be Equal As Integers    ${check.rc}    0
    Should Be Empty    ${check.stderr}

Firmware Update Over UART Should Switch Slots And Block Downgrades
    [Timeout]    300 seconds
    ${build}=    Set Variable    ${CURDIR}/../firmware/build
    Sign Image    ${build}/signer-b.bin    b    2    ${PTY_DIR}/b-v2.bin
    Sign Image    ${build}/signer.bin    a    3    ${PTY_DIR}/a-v3.bin

    # v1 in slot A -> v2 in slot B
    ${result}=    Update Firmware    ${build}/signer-slot-a.bin    ${PTY_DIR}/b-v2.bin
    Should Be Equal As Integers    ${result.rc}    0    ${result.stderr}
    Should Contain    ${result.stdout}    UPDATED slot A v1 -> slot B v2 (minimum now 2)

    # v2 in slot B -> v3 in slot A
    ${result}=    Update Firmware    ${PTY_DIR}/a-v3.bin    ${PTY_DIR}/b-v2.bin
    Should Be Equal As Integers    ${result.rc}    0    ${result.stderr}
    Should Contain    ${result.stdout}    UPDATED slot B v2 -> slot A v3 (minimum now 3)

    # The device key and the approval counter survive updates.
    ${result}=    Run Signer CLI While Emulating    firmware    info    --port    ${PTY_DIR}/uart
    Should Contain    ${result.stdout}    slot=A version=3 min=3 pending=none

    # A correctly signed but older image is refused by the host...
    ${result}=    Update Firmware    ${build}/signer-slot-a.bin    ${PTY_DIR}/b-v2.bin
    Should Be Equal As Integers    ${result.rc}    1
    Should Contain    ${result.stderr}    below the device minimum

Device Should Refuse A Downgrade Even If The Host Does Not Check
    [Timeout]    300 seconds
    ${build}=    Set Variable    ${CURDIR}/../firmware/build
    Sign Image    ${build}/signer-b.bin    b    2    ${PTY_DIR}/b-v2.bin
    Sign Image    ${build}/signer.bin    a    1    ${PTY_DIR}/a-v1.bin
    ${result}=    Update Firmware    ${build}/signer-slot-a.bin    ${PTY_DIR}/b-v2.bin
    Should Be Equal As Integers    ${result.rc}    0    ${result.stderr}
    # Correctly signed slot A image, version 1 < minimum 2: the device
    # must refuse to stage it.
    ${result}=    Run While Emulating    ${CURDIR}/upload_only.py
    ...    ${PTY_DIR}/uart    ${PTY_DIR}/a-v1.bin    A
    Should Be Equal As Integers    ${result.rc}    1
    Should Contain    ${result.stderr}    ERR IMAGE TOO_OLD
    ${result}=    Run Signer CLI While Emulating    firmware    info    --port    ${PTY_DIR}/uart
    Should Contain    ${result.stdout}    slot=B version=2 min=2 pending=none

Unconfirmed New Firmware Should Be Rolled Back And Reported
    [Timeout]    300 seconds
    ${build}=    Set Variable    ${CURDIR}/../firmware/build
    Sign Image    ${build}/test-hang-b.bin    b    2    ${PTY_DIR}/hang-v2.bin
    ${result}=    Update Firmware    ${build}/signer-slot-a.bin    ${PTY_DIR}/hang-v2.bin
    Should Be Equal As Integers    ${result.rc}    1
    Should Contain    ${result.stderr}    ROLLBACK B
    ${result}=    Run Signer CLI While Emulating    firmware    info    --port    ${PTY_DIR}/uart
    Should Contain    ${result.stdout}    slot=A version=1 min=1 pending=none

Attestation Should Name The Secure Element Firmware
    # The secure element hashes its own flash and signs the hash with the
    # device key; the host checks it against the firmware file.
    ${good}=    Run CLI With Device    attest    --port    ${PTY_DIR}/uart
    ...    --public-key-file    ${PTY_DIR}/device.hex
    ...    --expect-image    ${CURDIR}/../firmware/build/secure-element.bin
    Should Be Equal As Integers    ${good.rc}    0    ${good.stderr}
    Should Contain    ${good.stdout}    MATCHES
    ${other}=    Run CLI With Device    attest    --port    ${PTY_DIR}/uart
    ...    --public-key-file    ${PTY_DIR}/device.hex
    ...    --expect-image    ${CURDIR}/../firmware/build/signer.bin
    Should Be Equal As Integers    ${other.rc}    2
    Should Contain    ${other.stdout}    MISMATCH
