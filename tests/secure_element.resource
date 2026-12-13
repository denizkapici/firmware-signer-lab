*** Settings ***
Documentation     The secure element: a second simulated STM32F407 running
...               firmware/build/secure-element.elf, connected to the signer
...               MCU's USART3 (PB10/PB11) through a UART hub, with its own
...               display and rotary encoder.
Library           Process
Library           String

*** Variables ***
# The PIN the tests set. Zeros: entering it needs no turns, only presses.
${TEST_PIN}       000000
# The board the keywords work on: its two machines and the UART hub between
# them. Tests with several boards change these with Use Board.
${SE_MACHINE}     SecureElement
${SIGNER_MACHINE}    SignerLab
${SE_LINK}        selink

*** Keywords ***
Create Secure Element
    [Documentation]    Blank chip (key and counter sectors erased). Call before
    ...                creating the signer machine.
    # Run the machines in one thread, in turn: with parallel execution
    # Renode 1.17 can deadlock when two machines exchange UART bytes.
    Execute Command    emulation SetGlobalSerialExecution true
    Execute Command    mach create "${SE_MACHINE}"
    Execute Command    include @${CURDIR}/../simulation/SSD1306.cs
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../simulation/secure-element.repl
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-16k.bin 0x08008000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-16k.bin 0x0800C000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-64k.bin 0x08010000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-128k.bin 0x08020000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-128k.bin 0x08040000
    Execute Command    macro reset "sysbus LoadELF @${CURDIR}/../firmware/build/secure-element.elf"
    Execute Command    runMacro $reset

Use Board
    [Documentation]    Makes the keywords below work on another board
    ...                (its machines may not exist yet).
    [Arguments]    ${se_machine}    ${signer_machine}    ${se_link}
    Set Test Variable    ${SE_MACHINE}    ${se_machine}
    Set Test Variable    ${SIGNER_MACHINE}    ${signer_machine}
    Set Test Variable    ${SE_LINK}    ${se_link}

Connect Secure Element
    [Documentation]    Call with the signer machine selected.
    Execute Command    emulation CreateUARTHub "${SE_LINK}"
    Execute Command    connector Connect sysbus.usart3 ${SE_LINK}
    Execute Command    mach set "${SE_MACHINE}"
    Execute Command    connector Connect sysbus.uart4 ${SE_LINK}
    Execute Command    mach set "${SIGNER_MACHINE}"

On Secure Element
    [Documentation]    Runs a monitor command on the secure element machine.
    [Arguments]    ${command}
    Execute Command    mach set "${SE_MACHINE}"
    ${result}=    Execute Command    ${command}
    Execute Command    mach set "${SIGNER_MACHINE}"
    RETURN    ${result}

Power Cycle
    [Documentation]    Resets both chips, as removing power from the board does.
    Execute Command    pause
    On Secure Element    machine Reset
    Execute Command    machine Reset
    Start Emulation

Advance Secure Element Clock
    [Documentation]    Moves the secure element's millisecond clock (the
    ...                firmware's system_milliseconds) forward at once, so a
    ...                test does not have to simulate minutes of idling.
    [Arguments]    ${milliseconds}
    ${address}=    On Secure Element    sysbus GetSymbolAddress "system_milliseconds"
    ${now}=    On Secure Element    sysbus ReadDoubleWord ${address.strip()}
    ${later}=    Evaluate    (int($now.strip(), 0) + int($milliseconds)) & 0xFFFFFFFF
    On Secure Element    sysbus WriteDoubleWord ${address.strip()} ${later}
    Execute Command    emulation RunFor "0.010"

Secure Element Flash Word Should Be
    [Arguments]    ${address}    ${expected}
    ${word}=    On Secure Element    sysbus ReadDoubleWord ${address}
    Should Be Equal As Integers    ${word.strip()}    ${expected}

Set Encoder Contact
    [Documentation]    encoderA, encoderB or encoderSwitch: Press closes the
    ...                contact (the pin reads 0), Release opens it.
    [Arguments]    ${contact}    ${action}
    On Secure Element    sysbus.gpioPortB.${contact} ${action}
    Execute Command    emulation RunFor "0.002"

Turn Encoder Clockwise
    [Documentation]    One detent: A and B go 11 -> 01 -> 00 -> 10 -> 11.
    [Arguments]    ${clicks}=1
    FOR    ${click}    IN RANGE    ${clicks}
        Set Encoder Contact    encoderA    Press
        Set Encoder Contact    encoderB    Press
        Set Encoder Contact    encoderA    Release
        Set Encoder Contact    encoderB    Release
    END

Turn Encoder Counterclockwise
    [Arguments]    ${clicks}=1
    FOR    ${click}    IN RANGE    ${clicks}
        Set Encoder Contact    encoderB    Press
        Set Encoder Contact    encoderA    Press
        Set Encoder Contact    encoderB    Release
        Set Encoder Contact    encoderA    Release
    END

Press Encoder
    On Secure Element    sysbus.gpioPortB.encoderSwitch Press
    Execute Command    emulation RunFor "0.050"
    On Secure Element    sysbus.gpioPortB.encoderSwitch Release
    Execute Command    emulation RunFor "0.050"

Enter PIN On Secure Element
    [Documentation]    Each digit starts at 0: turn to it, then press.
    [Arguments]    ${pin}
    ${digits}=    Evaluate    [int(digit) for digit in $pin]
    FOR    ${digit}    IN    @{digits}
        Turn Encoder Clockwise    ${digit}
        Press Encoder
    END

Secure Element Display Should Show
    [Arguments]    @{expected}
    ${frame}=    On Secure Element    sysbus.i2c1.oled Frame
    ${result}=    Run Process    %{SIGNER_HOST_PYTHON=python3}    ${CURDIR}/oled.py
    ...    expect    ${frame}    @{expected}
    Should Be Equal As Integers    ${result.rc}    0    ${result.stdout}${result.stderr}

PIN Entry Should Show
    [Documentation]    The secure element's PIN entry screen, all 8 lines.
    [Arguments]    ${title}    ${entry}    ${notice}=${EMPTY}    ${tries}=${EMPTY}
    Secure Element Display Should Show    ${title}    ${EMPTY}    ${entry}    ${EMPTY}
    ...    ${notice}    ${tries}    TURN: CHANGE DIGIT    PRESS: NEXT DIGIT

Run Then Check PIN Entry
    [Documentation]    Lets the emulation run (Argon2 takes a while), then checks.
    [Arguments]    ${title}    ${entry}    ${notice}=${EMPTY}    ${tries}=${EMPTY}
    Execute Command    emulation RunFor "0.100"
    PIN Entry Should Show    ${title}    ${entry}    ${notice}    ${tries}

Run Then Check Secure Element Display
    [Arguments]    @{expected}
    Execute Command    emulation RunFor "0.100"
    Secure Element Display Should Show    @{expected}

Secure Element Should Become Unlocked
    Wait Until Keyword Succeeds    100x    0s    Run Then Check Secure Element Display
    ...    SIGNER LAB    ${EMPTY}    READY    ${EMPTY}    UNLOCKED    ${EMPTY}    ${EMPTY}
    ...    PRESS: MENU

Set PIN On Secure Element
    [Arguments]    ${pin}
    Enter PIN On Secure Element    ${pin}
    Enter PIN On Secure Element    ${pin}
    Secure Element Should Become Unlocked

Secure Element Display Text
    ${frame}=    On Secure Element    sysbus.i2c1.oled Frame
    ${result}=    Run Process    %{SIGNER_HOST_PYTHON=python3}    ${CURDIR}/oled.py
    ...    text    ${frame}
    @{lines}=    Split To Lines    ${result.stdout}
    RETURN    ${lines}

Unlock Secure Element
    [Documentation]    Sets the test PIN on a new secure element, or enters it
    ...                after the secure element restarted.
    @{lines}=    Secure Element Display Text
    IF    $lines[0] == 'SET A PIN'
        Set PIN On Secure Element    ${TEST_PIN}
    ELSE IF    $lines[0] == 'ENTER PIN'
        Enter PIN On Secure Element    ${TEST_PIN}
        Secure Element Should Become Unlocked
    END

Choose Code On Secure Element
    [Documentation]    Checks the approval screen, then moves the marker to the
    ...                code the host prints for the request (or, with
    ...                correct=False, to another one) and presses.
    [Arguments]    ${fields}    ${correct}=${True}
    @{parts}=    Split String    ${fields}
    ${code}=    Run Process    %{SIGNER_HOST_PYTHON=python3}    ${CURDIR}/oled.py
    ...    code    @{parts}
    Should Be Equal As Integers    ${code.rc}    0    ${code.stderr}
    ${frame}=    On Secure Element    sysbus.i2c1.oled Frame
    ${result}=    Run Process    %{SIGNER_HOST_PYTHON=python3}    ${CURDIR}/oled.py
    ...    approval    ${frame}    ${parts}[0]    ${parts}[1]    ${parts}[2]    ${code.stdout.strip()}
    Should Be Equal As Integers    ${result.rc}    0    ${result.stdout}${result.stderr}
    ${clicks}=    Evaluate    (int($result.stdout) + (0 if $correct else 1)) % 4
    Turn Encoder Clockwise    ${clicks}
    Press Encoder

Open Secure Element Menu Item
    [Documentation]    From the READY screen: a press opens the menu (v0.16),
    ...                ${item} clockwise detents move the marker
    ...                (0 BACK, 1 BACKUP 2 OF 3, 2 BACKUP 3 OF 5, 3 RESTORE KEY),
    ...                a press chooses.
    [Arguments]    ${item}
    Press Encoder
    Run Then Check Secure Element Display    MENU    ${EMPTY}    >BACK    ${SPACE}BACKUP 2 OF 3
    ...    ${SPACE}BACKUP 3 OF 5    ${SPACE}RESTORE KEY    ${EMPTY}    PRESS: CHOOSE
    Turn Encoder Clockwise    ${item}
    Press Encoder
    Execute Command    emulation RunFor "0.100"

Read Backup Shares
    [Documentation]    Writes down the shares the secure element shows, one
    ...                screen after the other, as a person would.
    [Arguments]    ${count}    ${threshold}
    @{shares}=    Create List
    FOR    ${x}    IN RANGE    1    ${count} + 1
        @{lines}=    Secure Element Display Text
        Should Be Equal As Strings    ${lines}[0]    SHARE ${x} OF ${count}, NEED ${threshold}
        ${share}=    Evaluate    " ".join($lines[1:6]).strip()
        Should Match Regexp    ${share}    ^([0-9A-F]{4} ){18}[0-9A-F]{2}$
        ${shares}=    Evaluate    $shares + [$share]
        Press Encoder
        Execute Command    emulation RunFor "0.100"
    END
    RETURN    ${shares}

Type Share On Secure Element
    [Documentation]    Each digit starts at 0: the shorter way round to it,
    ...                then a press.
    [Arguments]    ${share}
    ${digits}=    Evaluate    [int(c, 16) for c in $share.replace(" ", "")]
    FOR    ${digit}    IN    @{digits}
        IF    ${digit} <= 8
            Turn Encoder Clockwise    ${digit}
        ELSE
            Turn Encoder Counterclockwise    ${{16 - ${digit}}}
        END
        Press Encoder
    END
    Execute Command    emulation RunFor "0.100"

Backup Shares Should Give Key
    [Documentation]    signer-lab backup check, as on an offline computer.
    [Arguments]    ${public_key}    @{shares}
    ${directory}=    Evaluate    tempfile.mkdtemp(prefix="signer-backup-")    modules=tempfile
    Evaluate    pathlib.Path($directory, "device.hex").write_text($public_key + "\\n")
    ...    modules=pathlib
    Evaluate    pathlib.Path($directory, "shares.txt").write_text("\\n".join($shares) + "\\n")
    ...    modules=pathlib
    ${result}=    Run Process    %{SIGNER_HOST_PYTHON=python3}    -m    signer_lab
    ...    backup    check    --shares    ${directory}/shares.txt
    ...    --public-key-file    ${directory}/device.hex
    ...    env:PYTHONPATH=${CURDIR}/../host
    Evaluate    shutil.rmtree($directory)    modules=shutil
    Should Be Equal As Integers    ${result.rc}    0    ${result.stdout}${result.stderr}
    Should Contain    ${result.stdout}    MATCHES
