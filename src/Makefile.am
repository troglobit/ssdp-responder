AUTOMAKE_OPTIONS = subdir-objects
AM_CFLAGS        = -W -Wall -Wextra -Wno-unused -std=c11
AM_CPPFLAGS      = -D_PIDFILEDIR=\"@runstatedir@\" -D_CACHEDIR=\"@localstatedir@/@vardb@\"
AM_CPPFLAGS     += -D_FORTIFY_SOURCE=2

bin_PROGRAMS     = ssdp-scan
sbin_PROGRAMS    = ssdpd
check_PROGRAMS   =

ssdpd_SOURCES    = ssdpd.c compat.h netlink.c ssdp.c ssdp.h web.c queue.h
ssdpd_LDADD      = $(LIBS) $(LIBOBJS)

ssdp_scan_SOURCES = ssdp-scan.c compat.h ssdp.c ssdp.h uget.c queue.h
ssdp_scan_LDADD   = $(LIBS) $(LIBOBJS)

# Build uget's standalone entry point for the HTTP request test.
check_PROGRAMS  += uget
uget_SOURCES     = uget.c
uget_CPPFLAGS    = $(AM_CPPFLAGS) -U_CACHEDIR
EXTRA_DIST       = test-uget.py

check-local: uget$(EXEEXT)
	@if command -v python3 >/dev/null 2>&1; then \
		python3 "$(srcdir)/test-uget.py" ./uget$(EXEEXT); \
	else \
		echo "python3 not found, skipping test-uget.py"; \
	fi
