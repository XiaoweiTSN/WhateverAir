// Match both 25G332 AppleBCMWLANCore::prepareMedium entries. Auto's nominal speed is 54 Mbps. Query actual
// speed on the wireless interface. Publish once and retain both entries as controller properties since
// publishMediumDictionary copies shallowly.
const IONetworkMedium *automatic = nullptr, *none = nullptr;

bool prepareMedia() {
    auto *table=OSDictionary::withCapacity(2);
    if (!table) return false;
    auto *idle=IONetworkMedium::medium(kIOMediumIEEE80211None,0);
    auto *wifi=IONetworkMedium::medium(kIOMediumIEEE80211Auto,54000000);
    bool ok=idle && wifi && IONetworkMedium::addMedium(table,idle) &&
            IONetworkMedium::addMedium(table,wifi) && publishMediumDictionary(table);
    if (ok) {
        none=idle;
        automatic=wifi;
        ok=setSelectedMedium(automatic);
    }
    if (idle) idle->release();
    if (wifi) wifi->release();
    table->release();
    return ok;
}

IOReturn selectMedium(const IONetworkMedium *medium) override {
    if (!medium || (medium!=automatic && medium!=none)) return kIOReturnUnsupported;
    return setSelectedMedium(medium) ? kIOReturnSuccess : kIOReturnError;
}

bool publishCarrier(bool up) {
    return automatic && setLinkStatus(kIONetworkLinkValid | (up ? kIONetworkLinkActive : 0),
                                      up ? automatic : nullptr);
}
