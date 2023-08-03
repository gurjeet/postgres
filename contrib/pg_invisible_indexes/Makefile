MODULE_big = pg_invisible_indexes
DOCS = README.md
REGRESS = pg_invisible_indexes.TODO
OBJS=pg_invisible_indexes.o

ifdef USE_PGXS
PGXS = $(shell pg_config --pgxs)
include $(PGXS)
else
subdir = contrib/pg_invisible_indexes
top_builddir = ../..
include $(top_builddir)/src/Makefile.global

include $(top_srcdir)/contrib/contrib-global.mk
endif
