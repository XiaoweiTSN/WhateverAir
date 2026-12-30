#include "personal.hpp"
#include "software_radio.hpp"
#include "roam.hpp"

int main() {
    // Run the same regression with a smaller window independent of open-network or hardware capacity.
    using Backend=SoftwareRadio<PersonalAp<WirelessAp>,Personal,3>;
    roamWpa<Backend>();
    vectors();
    keyFailures<Backend>();
    protectedAggregation<Backend>([]([[maybe_unused]] auto &s,uint8_t){
#ifdef WA_HE80
        assert(s.metrics.link.txBudget==3);
#endif
    });
    retiringReplayProtection<Backend>();
    widebandScenarios<Backend>(3);
    using Buffered=SoftwareRadio<PersonalAp<WirelessAp>,Personal,9,29,7>;
    constexpr FlightExpectations depths{9,29,29,7,29,29};
    dynamicBudgetScenarios<Buffered>(depths);
    heCoexistenceAndRecovery<Buffered>(depths);
    // Fixed firmware windows may exceed the old nonaggregated limit and stay constant across BA and coexistence changes.
    using Fixed=SoftwareRadio<PersonalAp<WirelessAp>,Personal,21,21,5>;
    dynamicBudgetScenarios<Fixed>({21,21,21,5,21,21});
    rotationWhileScanning<Backend>();
    nativeWpa<Backend>(network<Desktop<Backend>>);
    {
        auto task=std::make_unique<PersonalTask<Backend>>();
        auto &s=*task;
        encryptedBroadcast(s);
        s.sleep();
    }
    auto task=std::make_unique<PersonalTask<Backend>>();
    auto &s=*task;
    personalLifecycle(s,[](const char *){});
}
