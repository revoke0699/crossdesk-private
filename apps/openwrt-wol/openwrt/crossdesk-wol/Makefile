include $(TOPDIR)/rules.mk

PKG_NAME:=crossdesk-wol
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-only
PKG_MAINTAINER:=CrossDesk

PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16

GO_PKG:=github.com/kunkundi/crossdesk/apps/openwrt-wol/agent
GO_PKG_LDFLAGS_X:=main.version=$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

define Package/crossdesk-wol
  SECTION:=net
  CATEGORY:=Network
  TITLE:=CrossDesk Wake-on-LAN agent
  URL:=https://github.com/kunkundi/crossdesk
  DEPENDS:=$(GO_ARCH_DEPENDS) +ca-bundle
endef

define Package/crossdesk-wol/description
  Stays connected to a self-hosted CrossDesk signaling server and wakes
  computers on the local network when a CrossDesk client asks for it.
endef

define Package/crossdesk-wol/conffiles
/etc/config/crossdesk-wol
/etc/crossdesk-wol/
endef

# The Go module lives next to this package in the CrossDesk repository.
define Build/Prepare
	$(CP) ../../agent/. $(PKG_BUILD_DIR)/
endef

define Package/crossdesk-wol/install
	$(call GoPackage/Package/Install/Bin,$(PKG_INSTALL_DIR))
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/config $(1)/etc/init.d $(1)/etc/uci-defaults
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/agent $(1)/usr/bin/crossdesk-wol
	$(INSTALL_DATA) -m 0600 ./files/crossdesk-wol.config $(1)/etc/config/crossdesk-wol
	$(INSTALL_BIN) ./files/crossdesk-wol.init $(1)/etc/init.d/crossdesk-wol
	$(INSTALL_BIN) ./files/crossdesk-wol.defaults $(1)/etc/uci-defaults/90-crossdesk-wol
endef

$(eval $(call GoBinPackage,crossdesk-wol))
$(eval $(call BuildPackage,crossdesk-wol))
