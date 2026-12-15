*** Settings ***
Documentation     M-of-N end to end: two simulated boards (each a signer MCU and
...               its secure element), the host CLI and a policy that needs
...               both devices for production; then the deployment gate.
Resource          ${RENODEKEYWORDS}
Resource          secure_element.resource
Library           Process
Library           OperatingSystem
Library           String
Suite Setup       Setup
Suite Teardown    Teardown
Test Setup        Prepare Two Boards
Test Teardown     Cleanup Two Boards
Test Timeout      240 seconds

*** Variables ***
${PTY_DIR}        ${EMPTY}
${HOST_DIR}       ${CURDIR}/../host
${FIRMWARE}       ${CURDIR}/../firmware/build/signer.bin
${BUILD}          ${CURDIR}/../firmware/build

*** Keywords ***
Use Board A
    Use Board    SecureElement    SignerLab    selink

Use Board B
    Use Board    SecureElement2    SignerLab2    selink2

Create Signer
    [Arguments]    ${board}
    Create Secure Element
    Execute Command    mach create "${SIGNER_MACHINE}"
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../simulation/signer.repl
    Execute Command    sysbus LoadBinary @${BUILD}/blank-16k.bin 0x08008000
    Execute Command    sysbus LoadBinary @${BUILD}/blank-16k.bin 0x0800C000
    Execute Command    sysbus LoadBinary @${BUILD}/blank-64k.bin 0x08010000
    Execute Command    sysbus LoadBinary @${BUILD}/blank-128k.bin 0x08020000
    Execute Command    sysbus LoadBinary @${BUILD}/blank-128k.bin 0x08040000
    Execute Command    sysbus LoadBinary @${BUILD}/blank-128k.bin 0x08060000
    Execute Command    sysbus LoadBinary @${BUILD}/blank-128k.bin 0x08080000
    Execute Command    sysbus LoadBinary @${BUILD}/signer-slot-a.bin 0x08020000
    Execute Command    macro reset "sysbus LoadELF @${BUILD}/bootloader.elf"
    Execute Command    runMacro $reset
    Connect Secure Element
    Execute Command    emulation CreateUartPtyTerminal "uart_${board}" "${PTY_DIR}/uart-${board}"
    Execute Command    connector Connect sysbus.uart4 uart_${board}
    ${tester}=    Create Terminal Tester    sysbus.uart4    timeout=10
    ...    machine=${SIGNER_MACHINE}    defaultPauseEmulation=true
    Set Test Variable    ${TESTER_${board}}    ${tester}

Prepare Two Boards
    ${directory}=    Evaluate    tempfile.mkdtemp(prefix="signer-m-of-n-")    modules=tempfile
    Set Test Variable    ${PTY_DIR}    ${directory}
    Reset Emulation
    Use Board A
    Create Signer    a
    Use Board B
    Create Signer    b
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true    testerId=${TESTER_a}
    Wait For Line On Uart    ^Signer firmware started$    treatAsRegex=true    testerId=${TESTER_b}
    Use Board A
    Enroll    a
    Unlock Secure Element
    Use Board B
    Enroll    b
    Unlock Secure Element
    Write Policy

Run CLI In Emulation
    [Documentation]    Runs the host CLI while the emulation advances; returns
    ...                its result. With choose=True the person chooses the
    ...                code on the current board once the request is pending.
    [Arguments]    ${name}    @{arguments}    ${choose}=${False}
    ${process}=    Start Process
    ...    %{SIGNER_HOST_PYTHON=python3}    -m    signer_lab    @{arguments}
    ...    env:PYTHONPATH=${HOST_DIR}
    ...    stdout=${PTY_DIR}/${name}.stdout    stderr=${PTY_DIR}/${name}.stderr
    ${chosen}=    Set Variable    ${False}
    FOR    ${index}    IN RANGE    600
        Execute Command    emulation RunFor "0.050"
        ${running}=    Is Process Running    ${process}
        IF    not ${running}    BREAK
        IF    ${choose} and not ${chosen}
            ${output}=    Get File    ${PTY_DIR}/${name}.stdout
            IF    'PENDING: choose the code on the device.' in $output
                Choose Code On Secure Element    ${OPERATION_FIELDS}
                ${chosen}=    Set Variable    ${True}
            END
        END
        Sleep    20 milliseconds
    END
    ${result}=    Wait For Process    ${process}    timeout=10 seconds    on_timeout=kill
    Log    ${result.stdout}
    Log    ${result.stderr}
    RETURN    ${result}

Run Script With Choices
    [Documentation]    Runs a command while the emulation advances. Each time
    ...                it asks a device (prints PENDING), the person at the
    ...                next board of ${boards} chooses the host's code.
    [Arguments]    ${name}    ${boards}    @{command}
    ${process}=    Start Process    @{command}
    ...    env:SIGNER_HOST_PYTHON=%{SIGNER_HOST_PYTHON=python3}
    ...    stdout=${PTY_DIR}/${name}.stdout    stderr=${PTY_DIR}/${name}.stderr
    @{remaining}=    Split String    ${boards}
    ${chosen}=    Set Variable    ${0}
    FOR    ${index}    IN RANGE    1200
        Execute Command    emulation RunFor "0.050"
        ${running}=    Is Process Running    ${process}
        IF    not ${running}    BREAK
        ${output}=    Get File    ${PTY_DIR}/${name}.stdout
        ${pending}=    Evaluate    $output.count('PENDING: choose the code on the device.')
        IF    ${pending} > ${chosen}
            IF    $remaining[${chosen}] == 'a'
                Use Board A
            ELSE
                Use Board B
            END
            # The fields of the operation, as 'request' printed them.
            ${fields}=    Evaluate    re.search(r"^REQUEST3 (.+)$", $output, re.M).group(1)
            ...    modules=re
            Choose Code On Secure Element    ${fields}
            ${chosen}=    Evaluate    ${chosen} + 1
        END
        Sleep    20 milliseconds
    END
    ${result}=    Wait For Process    ${process}    timeout=10 seconds    on_timeout=kill
    Log    ${result.stdout}
    Log    ${result.stderr}
    RETURN    ${result}

Deploy
    ${result}=    Run Process    bash    ${CURDIR}/../scripts/deploy-gated.sh
    ...    --target    production    --policy    ${PTY_DIR}/target-policy.json
    ...    --state    ${PTY_DIR}/gate-production.json    --receipt    ${PTY_DIR}/quorum.json
    ...    --log    ${PTY_DIR}/log    --log-key    ${PTY_DIR}/target-log.pub
    ...    ${FIRMWARE}    ${PTY_DIR}/deployed
    ...    env:SIGNER_HOST_PYTHON=%{SIGNER_HOST_PYTHON=python3}
    Log    ${result.stdout}
    Log    ${result.stderr}
    RETURN    ${result}

Enroll
    [Arguments]    ${board}
    ${result}=    Run CLI In Emulation    enroll-${board}    enroll
    ...    --port    ${PTY_DIR}/uart-${board}    --key-out    ${PTY_DIR}/device-${board}.hex
    Should Be Equal As Integers    ${result.rc}    0    ${result.stderr}

Write Policy
    ${a}=    Get File    ${PTY_DIR}/device-a.hex
    ${b}=    Get File    ${PTY_DIR}/device-b.hex
    Should Not Be Equal    ${a}    ${b}    Two boards must not share a key.
    ${policy}=    Catenate    SEPARATOR=
    ...    {"version": 1, "devices": {"a": "${a.strip()}", "b": "${b.strip()}"},
    ...    "targets": {"production": {"approvers": ["a", "b"], "required": 2},
    ...    "staging": {"approvers": ["a", "b"], "required": 1}}}
    Create File    ${PTY_DIR}/policy.json    ${policy}

Request Operation
    [Arguments]    ${target}=production
    ${result}=    Run Process    %{SIGNER_HOST_PYTHON=python3}    -m    signer_lab
    ...    request    ${FIRMWARE}    --target    ${target}    --ttl    3600
    ...    --database    ${PTY_DIR}/approvals.sqlite3    --out    ${PTY_DIR}/operation.json
    ...    env:PYTHONPATH=${HOST_DIR}
    Should Be Equal As Integers    ${result.rc}    0    ${result.stderr}
    ${fields}=    Evaluate    $result.stdout.strip().split("\\n")[-1].split(" ", 1)[1]
    Set Test Variable    ${OPERATION_FIELDS}    ${fields}

Approve On Board
    [Documentation]    The person at this board chooses the host's code.
    [Arguments]    ${board}
    IF    $board == 'a'
        Use Board A
    ELSE
        Use Board B
    END
    ${result}=    Run CLI In Emulation    approve-${board}    approve
    ...    --operation    ${PTY_DIR}/operation.json    --port    ${PTY_DIR}/uart-${board}
    ...    --public-key-file    ${PTY_DIR}/device-${board}.hex
    ...    --receipt-out    ${PTY_DIR}/receipt-${board}.json    --timeout    60
    ...    choose=${True}
    RETURN    ${result}

Accept
    [Arguments]    @{receipts}    ${out}=${EMPTY}
    @{arguments}=    Create List    accept    ${FIRMWARE}    --target    production
    ...    --database    ${PTY_DIR}/approvals.sqlite3    --policy    ${PTY_DIR}/policy.json
    FOR    ${receipt}    IN    @{receipts}
        Append To List    ${arguments}    --receipt    ${PTY_DIR}/${receipt}
    END
    IF    $out
        Append To List    ${arguments}    --receipt-out    ${PTY_DIR}/${out}
    END
    ${result}=    Run Process    %{SIGNER_HOST_PYTHON=python3}    -m    signer_lab
    ...    @{arguments}    env:PYTHONPATH=${HOST_DIR}
    Log    ${result.stdout}
    Log    ${result.stderr}
    RETURN    ${result}

Cleanup Two Boards
    Run Keyword And Continue On Failure    Terminate All Processes    kill=True
    Run Keyword And Continue On Failure    Test Teardown
    Run Keyword And Continue On Failure    Reset Emulation
    IF    $PTY_DIR != ""
        Remove Directory    ${PTY_DIR}    recursive=True
    END

*** Test Cases ***
Production Should Need Both Devices
    Request Operation
    ${a}=    Approve On Board    a
    Should Be Equal As Integers    ${a.rc}    0    ${a.stderr}
    Should Contain    ${a.stdout}    not consumed

    # One device is not enough for production, and nothing is consumed.
    ${one}=    Accept    receipt-a.json
    Should Be Equal As Integers    ${one.rc}    1
    Should Contain    ${one.stderr}    needs 2
    File Should Not Exist    ${PTY_DIR}/quorum.json

    ${b}=    Approve On Board    b
    Should Be Equal As Integers    ${b.rc}    0    ${b.stderr}
    ${both}=    Accept    receipt-a.json    receipt-b.json    out=quorum.json
    Should Be Equal As Integers    ${both.rc}    0    ${both.stderr}
    Should Contain    ${both.stdout}    Approved by a, b

    # Single use: the same receipts cannot be accepted again.
    ${again}=    Accept    receipt-a.json    receipt-b.json
    Should Be Equal As Integers    ${again.rc}    1
    Should Contain    ${again.stderr}    already consumed

    # Offline, with the keys the two simulated devices generated: the
    # quorum receipt meets the policy, one device's receipt does not.
    Reset Emulation
    ${quorum}=    Run Process    %{SIGNER_HOST_PYTHON=python3}    -m    signer_lab
    ...    verify    ${FIRMWARE}    --receipt    ${PTY_DIR}/quorum.json
    ...    --policy    ${PTY_DIR}/policy.json    --target    production
    ...    env:PYTHONPATH=${HOST_DIR}
    Should Be Equal As Integers    ${quorum.rc}    0    ${quorum.stderr}
    Should Contain    ${quorum.stdout}    approved by a, b
    ${single}=    Run Process    %{SIGNER_HOST_PYTHON=python3}    -m    signer_lab
    ...    verify    ${FIRMWARE}    --receipt    ${PTY_DIR}/receipt-b.json
    ...    --policy    ${PTY_DIR}/policy.json    env:PYTHONPATH=${HOST_DIR}
    Should Be Equal As Integers    ${single.rc}    1
    Should Contain    ${single.stderr}    needs 2

Deployment Should Need Both Devices And Happen Once
    # The deciding host: its device list and policy. The target keeps its
    # own copy of the policy and its own gate state.
    ${devices}=    Catenate    SEPARATOR=\n
    ...    a ${PTY_DIR}/uart-a ${PTY_DIR}/device-a.hex
    ...    b ${PTY_DIR}/uart-b ${PTY_DIR}/device-b.hex
    Create File    ${PTY_DIR}/devices    ${devices}\n
    Copy File    ${PTY_DIR}/policy.json    ${PTY_DIR}/target-policy.json
    ${init}=    Run Process    bash    ${CURDIR}/../scripts/signer-lab    log    init
    ...    ${PTY_DIR}/log    env:SIGNER_HOST_PYTHON=%{SIGNER_HOST_PYTHON=python3}
    Should Be Equal As Integers    ${init.rc}    0    ${init.stderr}
    Copy File    ${PTY_DIR}/log/log.pub    ${PTY_DIR}/target-log.pub
    ${operation}=    Run Script With Choices    collect    a b
    ...    bash    ${CURDIR}/../scripts/collect-approvals.sh
    ...    --target    production    --database    ${PTY_DIR}/approvals.sqlite3
    ...    --policy    ${PTY_DIR}/policy.json    --devices    ${PTY_DIR}/devices
    ...    --out    ${PTY_DIR}/quorum.json    --log    ${PTY_DIR}/log    ${FIRMWARE}
    Should Be Equal As Integers    ${operation.rc}    0    ${operation.stderr}
    Should Contain    ${operation.stdout}    Approved by a, b
    Should Contain    ${operation.stdout}    Logged as entry 0

    ${first}=    Deploy
    Should Be Equal As Integers    ${first.rc}    0    ${first.stderr}
    Should Contain    ${first.stdout}    DEPLOYED ${PTY_DIR}/deployed/signer.bin
    File Should Exist    ${PTY_DIR}/deployed/signer.bin

    # The dashboard (v0.19) sees the same: nothing pending, one operation
    # consumed by both devices, the log verified without gaps, the gate
    # has deployed it once.
    ${board}=    Run Process    bash    ${CURDIR}/../scripts/signer-lab    dashboard
    ...    --database    ${PTY_DIR}/approvals.sqlite3    --policy    ${PTY_DIR}/policy.json
    ...    --log    ${PTY_DIR}/log    --log-key    ${PTY_DIR}/target-log.pub
    ...    --gate-state    ${PTY_DIR}/gate-production.json    --once    ${PTY_DIR}/status.json
    ...    env:SIGNER_HOST_PYTHON=%{SIGNER_HOST_PYTHON=python3}
    Should Be Equal As Integers    ${board.rc}    0    ${board.stderr}
    ${status}=    Evaluate    json.loads(pathlib.Path($PTY_DIR, "status.json").read_text())
    ...    modules=json,pathlib
    Should Be Empty    ${status}[errors]
    Should Be Empty    ${status}[pending]
    ${approvers}=    Evaluate    [a["device"] for a in $status["consumed"][0]["approvals"]]
    Should Be Equal    ${approvers}    ${{["a", "b"]}}
    Should Be True    $status["log"]["verified"] and $status["log"]["size"] == 1
    Should Be Empty    ${status}[log][gaps]
    Should Be Equal As Integers    ${status}[gates][0][deployed]    1

    # The same receipt cannot deploy again, whatever the host's database says.
    Remove File    ${PTY_DIR}/deployed/signer.bin
    Remove File    ${PTY_DIR}/approvals.sqlite3
    ${second}=    Deploy
    Should Be Equal As Integers    ${second.rc}    1
    Should Contain    ${second.stderr}    already deployed
    File Should Not Exist    ${PTY_DIR}/deployed/signer.bin

    # Anyone with a copy of the log sees the approval: both devices, their
    # counters, and no counter that was signed but not logged.
    ${audit}=    Run Process    bash    ${CURDIR}/../scripts/signer-lab    log    audit
    ...    ${PTY_DIR}/log    --log-key    ${PTY_DIR}/target-log.pub
    ...    --policy    ${PTY_DIR}/policy.json
    ...    env:SIGNER_HOST_PYTHON=%{SIGNER_HOST_PYTHON=python3}
    Should Be Equal As Integers    ${audit.rc}    0    ${audit.stderr}
    Should Contain    ${audit.stdout}    ENTRY 0
    Should Contain    ${audit.stdout}    0 devices with gaps
