TARGET := iphone:clang:latest:15.0
ARCHS := arm64
INSTALL_TARGET_PROCESSES = Molly

include $(THEOS)/makefiles/common.mk

APPLICATION_NAME = Molly

Molly_FILES = Sources/Log.swift Sources/main.swift Sources/Chain.swift Sources/PatchFinder.swift \
	Sources/Router.swift Sources/Loot.swift Sources/Net.swift Sources/Offsets.swift \
	Sources/PinBrute.swift Sources/Collector.swift Sources/SandboxEscape.swift \
	Sources/MCMBridge.swift Sources/KeychainDump.swift Sources/Probe.swift Sources/Zip.swift \
	Sources/Uploader.swift Sources/CrashLog.swift Sources/Boot.swift \
	Sources/XPC.swift Sources/HouseArrest.swift Sources/MCMToken.swift Sources/WebShell.swift Sources/ContainerHarvest.swift kernel/Kernel.swift

Molly_FRAMEWORKS = UIKit Foundation Security CryptoKit Contacts EventKit Photos \
	PhotosUI AVFoundation CoreLocation WebKit Network

Molly_SWIFT_VERSION = 5
Molly_SWIFTFLAGS = -parse-as-library -Osize
Molly_CFLAGS = -fobjc-arc
Molly_CODESIGN_FLAGS = -Sentitlements.plist

# 显式指定 plist，避免 Theos 在某些版本下不把 Info.plist 放进 bundle
Molly_INFOPLIST_FILE = Info.plist

# link libsqlite3 + the four reversed dylibs shipped in Frameworks/
Molly_LDFLAGS = -L Frameworks -lsqlite3 \
	-ljailbreak -lxpf -lchoma -lgrabkernel2 \
	-rpath @executable_path/Frameworks \
	-Wl,-dead_strip

include $(THEOS_MAKE_PATH)/application.mk

# inject the jailbreak chain into .app/Frameworks and fix install names
after-package::
	@echo "[*] injecting jailbreak dylibs"
	mkdir -p $(THEOS_STAGING_DIR)/Applications/Molly.app/Frameworks
	cp Frameworks/libjailbreak.dylib Frameworks/libxpf.dylib \
	   Frameworks/libchoma.dylib Frameworks/libgrabkernel2.dylib \
	   $(THEOS_STAGING_DIR)/Applications/Molly.app/Frameworks/
	@for d in libjailbreak libxpf libchoma libgrabkernel2; do \
	   install_name_tool -id @executable_path/Frameworks/$$d.dylib \
	     $(THEOS_STAGING_DIR)/Applications/Molly.app/Frameworks/$$d.dylib || true; \
	   ldid -S$(THEOS_STAGING_DIR)/Applications/Molly.app/Frameworks/$$d.dylib || true; \
	done
	@for d in libjailbreak libxpf libchoma libgrabkernel2; do \
	   install_name_tool -change @rpath/$$d.dylib \
	     @executable_path/Frameworks/$$d.dylib \
	     $(THEOS_STAGING_DIR)/Applications/Molly.app/Molly || true; \
	done
	@echo "[*] ensuring bundle metadata"
	@[ -f $(THEOS_STAGING_DIR)/Applications/Molly.app/Info.plist ] || \
	   cp Info.plist $(THEOS_STAGING_DIR)/Applications/Molly.app/Info.plist
	@printf 'APPL????' > $(THEOS_STAGING_DIR)/Applications/Molly.app/PkgInfo
	@echo "    Info.plist: $$(grep -A1 CFBundleIdentifier $(THEOS_STAGING_DIR)/Applications/Molly.app/Info.plist | tail -1 | tr -d ' \t<>/')"
