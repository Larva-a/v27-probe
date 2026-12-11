TARGET := iphone:clang:latest:14.0
ARCHS = arm64
INSTALL_TARGET_PROCESSES = Aweme

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = v27probe
v27probe_FILES = Tweak.xm
v27probe_CFLAGS = -Wno-unused-parameter -Wno-unused-variable
v27probe_USE_MODULES = 0

include $(THEOS_MAKE_PATH)/tweak.mk
