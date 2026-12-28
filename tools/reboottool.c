/* reboottool: reboot(LINUX_REBOOT_CMD_RESTART2, "edl") -> kernel_restart("edl")
 * oxygen msm_restart_prepare sees cmd=="edl" -> warm reset. Freestanding. */
typedef unsigned long u64;

static long sys4(long n, long a, long b, long c, long d)
{
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x8 __asm__("x8") = n;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
	return x0;
}

void main(void)
{
	sys4(142, 0xfee1dead, 0x28121969, 0xa1b2c3d4, (long)"edl");
	/* not reached */
	sys4(93, 0, 0, 0, 0);
}
