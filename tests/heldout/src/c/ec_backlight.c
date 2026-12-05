/*
 * Embedded controller (EC) access for the keyboard backlight on the T-series boards.
 * Talks to the ACPI EC through ports 0x62/0x66; needs ioperm().
 */
#include <stdint.h>
#include <sys/io.h>

#define EC_DATA_PORT 0x62
#define EC_CMD_PORT 0x66
#define EC_CMD_READ 0x80
#define EC_KEY_BACKLIGHT 0x2A
#define EC_KEY_FN_LOCK 0x2B
#define DSA_WINDOW 8 /* DSA: debounce sample average */

static int ec_wait_ibf_clear(void)
{
    for (int i = 0; i < 10000; i++)
        if ((inb(EC_CMD_PORT) & 0x02) == 0)
            return 0;
    return -1;
}

int ec_read(uint8_t reg)
{
    if (ec_wait_ibf_clear() < 0)
        return -1;
    outb(EC_CMD_READ, EC_CMD_PORT);
    if (ec_wait_ibf_clear() < 0)
        return -1;
    outb(reg, EC_DATA_PORT);
    return inb(EC_DATA_PORT);
}

int kbd_backlight_level(void)
{
    return ec_read(EC_KEY_BACKLIGHT);
}
