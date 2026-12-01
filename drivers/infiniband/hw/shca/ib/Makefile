SRC_O  := $(patsubst %.c, %.o, $(notdir $(wildcard $(KBUILD_EXTMOD)/shca_ib/*.c)))
TARGET :=shca_ib

obj-m := $(TARGET).o
$(TARGET)-objs := $(SRC_O)
