MODULE_big = atago_ed25519
OBJS = atago_ed25519.o
EXTENSION = atago_ed25519
DATA = atago_ed25519--1.0.sql
SHLIB_LINK = -lsodium

PG_CONFIG = pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)
