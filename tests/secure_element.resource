*** Settings ***
Documentation     The secure element: a second simulated STM32F407 running
...               firmware/build/secure-element.elf, connected to the signer
...               MCU's USART3 (PB10/PB11) through a UART hub.

*** Keywords ***
Create Secure Element
    [Documentation]    Blank chip (key and counter sectors erased). Call before
    ...                creating the signer machine.
    # Run the machines in one thread, in turn: with parallel execution
    # Renode 1.17 can deadlock when two machines exchange UART bytes.
    Execute Command    emulation SetGlobalSerialExecution true
    Execute Command    mach create "SecureElement"
    Execute Command    include @${CURDIR}/../simulation/SSD1306.cs
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../simulation/secure-element.repl
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-16k.bin 0x08008000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-16k.bin 0x0800C000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-64k.bin 0x08010000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-128k.bin 0x08020000
    Execute Command    sysbus LoadBinary @${CURDIR}/../firmware/build/blank-128k.bin 0x08040000
    Execute Command    macro reset "sysbus LoadELF @${CURDIR}/../firmware/build/secure-element.elf"
    Execute Command    runMacro $reset

Connect Secure Element
    [Documentation]    Call with the signer machine ("SignerLab") selected.
    Execute Command    emulation CreateUARTHub "selink"
    Execute Command    connector Connect sysbus.usart3 selink
    Execute Command    mach set "SecureElement"
    Execute Command    connector Connect sysbus.uart4 selink
    Execute Command    mach set "SignerLab"

On Secure Element
    [Documentation]    Runs a monitor command on the secure element machine.
    [Arguments]    ${command}
    Execute Command    mach set "SecureElement"
    ${result}=    Execute Command    ${command}
    Execute Command    mach set "SignerLab"
    RETURN    ${result}

Power Cycle
    [Documentation]    Resets both chips, as removing power from the board does.
    Execute Command    pause
    On Secure Element    machine Reset
    Execute Command    machine Reset
    Start Emulation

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
