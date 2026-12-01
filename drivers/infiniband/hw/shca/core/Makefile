SRC_O  := $(patsubst %.c, %.o, $(notdir $(wildcard $(KBUILD_EXTMOD)/shca_core/*.c)))
TARGET := shca_core

obj-m := $(TARGET).o
$(TARGET)-objs := $(SRC_O)
