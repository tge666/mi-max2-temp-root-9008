/* keytool: create a user key and set a 3-second timeout.
 * Triggers key_schedule_gc() -> mod_timer(&key_gc_timer, now+3s).
 * Freestanding aarch64 (no libc). */
typedef unsigned long u64;
typedef unsigned char u8;

static long sys5(long n, long a, long b, long c, long d, long e)
{
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x4 __asm__("x4") = e;
	register long x8 __asm__("x8") = n;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "memory");
	return x0;
}

static unsigned long slen(const char *s)
{
	unsigned long n = 0;
	while (s[n]) n++;
	return n;
}

static void print(const char *s)
{
	sys5(64, 1, (long)s, (long)slen(s), 0, 0);
}

static void printdec(long v)
{
	char b[24];
	int i = 23;
	b[23] = 0;
	if (v < 0) { print("-"); v = -v; }
	if (!v) { print("0"); return; }
	while (v) { b[--i] = (char)('0' + v % 10); v /= 10; }
	print(&b[i]);
}

void main(void)
{
	long k = sys5(217, (long)"user", (long)"wren", (long)"x", 1, -2);
	print("add_key="); printdec(k); print("\n");
	if (k > 0) {
		long r = sys5(219, 15, k, 3, 0, 0);
		print("set_timeout="); printdec(r); print("\n");
	}
	sys5(93, 0, 0, 0, 0, 0);
}
