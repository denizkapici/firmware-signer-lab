// SSD1306 128x64 OLED display controller on I2C, for Renode.
//
// Loaded at run time with "include @simulation/SSD1306.cs" before the
// platform description (simulation/signer.repl) is loaded.
//
// Models what the firmware uses: the command / data control bytes, the
// command set with its argument counts, horizontal and page addressing,
// the column / page window, and display on / off. The 1024-byte display
// RAM can be read from the monitor or tests:
//
//   sysbus.i2c1.oled Frame     hex of the RAM, page by page (1024 bytes)
//   sysbus.i2c1.oled Screen    the picture as 64 lines of '#' and '.'
//   sysbus.i2c1.oled DisplayOn
//
// tests/oled.py decodes Frame back to text with the firmware's font.

using System;
using System.Collections.Generic;
using System.Text;
using Antmicro.Renode.Core;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals.I2C;

namespace Antmicro.Renode.Peripherals.Mocks
{
    public class SSD1306 : II2CPeripheral
    {
        public SSD1306()
        {
            Reset();
        }

        public void Reset()
        {
            Array.Clear(ram, 0, ram.Length);
            arguments.Clear();
            command = -1;
            argumentsNeeded = 0;
            DisplayOn = false;
            addressingMode = PageAddressing;
            columnStart = 0;
            columnEnd = Width - 1;
            pageStart = 0;
            pageEnd = Pages - 1;
            column = 0;
            page = 0;
            DataBytes = 0;
        }

        public void Write(byte[] data)
        {
            // Each transfer starts with a control byte: bit 6 (D/C#) selects
            // data or commands, bit 7 (Co) set means only one byte follows
            // before the next control byte.
            var i = 0;
            while(i < data.Length)
            {
                var control = data[i++];
                var isData = (control & 0x40) != 0;
                var continuation = (control & 0x80) != 0;
                var end = continuation ? Math.Min(i + 1, data.Length) : data.Length;
                for(; i < end; i++)
                {
                    if(isData)
                    {
                        WriteData(data[i]);
                    }
                    else
                    {
                        WriteCommandByte(data[i]);
                    }
                }
            }
        }

        public byte[] Read(int count = 1)
        {
            // The status byte: bit 6 set while the display is off.
            var result = new byte[count];
            for(var i = 0; i < count; i++)
            {
                result[i] = (byte)(DisplayOn ? 0x00 : 0x40);
            }
            return result;
        }

        public void FinishTransmission()
        {
        }

        public bool DisplayOn { get; private set; }

        public int DataBytes { get; private set; }

        public string Frame
        {
            get
            {
                var text = new StringBuilder(ram.Length * 2);
                foreach(var b in ram)
                {
                    text.Append(b.ToString("x2"));
                }
                return text.ToString();
            }
        }

        public string Screen
        {
            get
            {
                var text = new StringBuilder();
                for(var y = 0; y < Pages * 8; y++)
                {
                    for(var x = 0; x < Width; x++)
                    {
                        var on = (ram[(y / 8) * Width + x] >> (y % 8) & 1) != 0;
                        text.Append(on ? '#' : '.');
                    }
                    text.Append('\n');
                }
                return text.ToString();
            }
        }

        private void WriteData(byte value)
        {
            ram[page * Width + column] = value;
            DataBytes++;
            if(addressingMode == HorizontalAddressing)
            {
                if(column < columnEnd)
                {
                    column++;
                }
                else
                {
                    column = columnStart;
                    page = page < pageEnd ? page + 1 : pageStart;
                }
            }
            else if(addressingMode == VerticalAddressing)
            {
                if(page < pageEnd)
                {
                    page++;
                }
                else
                {
                    page = pageStart;
                    column = column < columnEnd ? column + 1 : columnStart;
                }
            }
            else if(column < Width - 1)
            {
                column++;
            }
        }

        private void WriteCommandByte(byte value)
        {
            if(argumentsNeeded > 0)
            {
                arguments.Add(value);
                if(--argumentsNeeded == 0)
                {
                    ExecuteWithArguments();
                }
                return;
            }

            if(value <= 0x0F && addressingMode == PageAddressing)
            {
                column = (column & 0xF0) | value;
                return;
            }
            if(value >= 0x10 && value <= 0x1F && addressingMode == PageAddressing)
            {
                column = ((value & 0x07) << 4) | (column & 0x0F);
                return;
            }
            if(value >= 0xB0 && value <= 0xB7)
            {
                page = value & 0x07;
                return;
            }

            switch(value)
            {
            case 0xAE:
                DisplayOn = false;
                return;
            case 0xAF:
                DisplayOn = true;
                return;
            case 0x20: case 0x81: case 0x8D: case 0xA8: case 0xD3:
            case 0xD5: case 0xD9: case 0xDA: case 0xDB:
                Expect(value, 1);
                return;
            case 0x21: case 0x22: case 0xA3:
                Expect(value, 2);
                return;
            case 0x29: case 0x2A:
                Expect(value, 5);
                return;
            case 0x26: case 0x27:
                Expect(value, 6);
                return;
            default:
                // 0x40-0x7F start line, 0xA0/A1 segment remap, 0xA4/A5,
                // 0xA6/A7, 0xC0/C8 COM direction, 0x2E/2F scrolling and
                // 0xE3 (NOP) need no arguments and do not change the RAM.
                if(!(value >= 0x40 && value <= 0x7F) && Array.IndexOf(NoArgumentCommands, value) < 0)
                {
                    this.Log(LogLevel.Warning, "Unknown command 0x{0:X2}", value);
                }
                return;
            }
        }

        private void Expect(byte value, int count)
        {
            command = value;
            argumentsNeeded = count;
            arguments.Clear();
        }

        private void ExecuteWithArguments()
        {
            switch(command)
            {
            case 0x20:
                addressingMode = arguments[0] & 0x03;
                if(addressingMode == 3)
                {
                    this.Log(LogLevel.Warning, "Invalid addressing mode 3");
                    addressingMode = PageAddressing;
                }
                break;
            case 0x21:
                columnStart = arguments[0] & 0x7F;
                columnEnd = arguments[1] & 0x7F;
                column = columnStart;
                break;
            case 0x22:
                pageStart = arguments[0] & 0x07;
                pageEnd = arguments[1] & 0x07;
                page = pageStart;
                break;
            }
            command = -1;
        }

        private const int Width = 128;
        private const int Pages = 8;
        private const int HorizontalAddressing = 0;
        private const int VerticalAddressing = 1;
        private const int PageAddressing = 2;

        private static readonly byte[] NoArgumentCommands =
        {
            0xA0, 0xA1, 0xA4, 0xA5, 0xA6, 0xA7, 0xC0, 0xC8, 0x2E, 0x2F, 0xE3,
        };

        private readonly byte[] ram = new byte[Width * Pages];
        private readonly List<byte> arguments = new List<byte>();
        private int command;
        private int argumentsNeeded;
        private int addressingMode;
        private int columnStart;
        private int columnEnd;
        private int pageStart;
        private int pageEnd;
        private int column;
        private int page;
    }
}
