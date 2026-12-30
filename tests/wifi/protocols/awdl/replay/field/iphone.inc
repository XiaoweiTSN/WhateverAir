// Sanitized 25G332 timing.jsonl inputs retain only the two schedules, TLV 4 and relative intervals.
// Exclude driver decisions, window events, ACK results and wall time. One schedule slot spans four on-air AWs.
constexpr uint8_t full[16]={149,149,149,149,149,149,161,161,6,149,149,149,149,149,161,161};
constexpr uint8_t classes[16]={128,128,128,128,128,128,128,128,81,128,128,128,128,128,128,128};
constexpr uint8_t cached143[16]={149,149,149,149,0,0,0,0,6,149,149,149,0,0,0,0};
// SET 129 from e59eee792037 #791 and #868. The control has no shared home slots after slots 8 and 10.
constexpr uint8_t idle36[16]={36,36,149,0,0,0,0,36,6,36,149,36,0,0,0,36};
constexpr uint8_t gaps36[16]={36,0,149,0,0,149,36,36,6,0,149,0,0,149,36,36};
// Local and phone schedules from #332 and #344 in the same capture. PSF arrival is relative to local slot 8.
constexpr uint8_t sparse36[16]={36,0,149,0,0,0,0,0,6,0,149,0,0,0,0,0};
constexpr uint8_t powerSave[16]={161,0,149,0,0,0,0,0,6,0,149,0,0,0,0,0};
// e2528ca8f823 #1060..1063. The peer stays on full as the local schedule changes from busy through middle to full.
constexpr uint8_t busy[16]={149,149,149,149,161,161,161,161,6,149,149,149,161,161,161,161};
constexpr uint8_t middle[16]={149,149,149,149,149,0,0,0,6,149,149,149,149,0,0,0};

constexpr uint8_t prior143[16]={161,0,149,0,0,149,161,161,6,0,149,0,0,149,161,161};
// Time starts at the first reception in each group. Keep the original down even for late MI arrivals.
struct Sample { unsigned us; uint16_t counter; uint8_t down; };
// e59eee792037 #332 and #344. Different-tree PSFs relative to the start of slot 8.
constexpr Sample drift332{37729,8020,49},drift344{29613,8660,57};
// e2528ca8f823 #1060..1063. Different trees with local schedules busy, middle, middle, full.
constexpr Sample differentRoot[]={{0,9993,40},{454746,10021,40},{910268,10049,42},{1305285,10073,42}};
// 00625879e4fb in order: #1330..1333, #1954..1955, #2005..2007, #1345..1347.
constexpr Sample plus[]={{0,9725,35},{65697,9729,35},{201713,9737,36},{328001,9745,35}};
constexpr Sample minus[]={{0,13609,40},{132672,13617,38}};
constexpr Sample late5[]={{0,13954,27},{134171,13961,48},{175102,13965,48}};
constexpr Sample late2[]={{0,9821,42},{102065,9825,42},{262315,9837,42}};
// 00625879e4fb #1451..1453. The last two projections trail the first by 8300 and 9814 µs.
constexpr Sample pairShift[]={{0,10525,47},{71788,10528,49},{204374,10536,49}};
// e2528ca8f823 slice 72. Use the issue-to-interrupt interval only as asynchronous input.
constexpr unsigned scanEventUs=195913;
// 00625879e4fb #545 to #546 switches from 161 to 6. Both schedules in #546 share consecutive 149 slots only at 9 and 10.
constexpr Sample before717[]={{0,4637,43},{67058,4641,43}};
constexpr uint8_t sparse717[16]={149,149,149,0,0,0,0,0,6,149,149,0,0,0,0,0};
// op717 request to readiness includes about 660 µs of departure preparation.
constexpr unsigned left717=10138,prepare717=660,switch717=9574;
// For 882/1363/1625/1759, replay same-slot changes at first observation within the slot. SET 129 timing is approximate.
struct Refresh { uint16_t number; unsigned offset; };
constexpr Refresh changes[]={{6464,33458},{11584,878},{14336,7831},{15744,9488}};
