#pragma once

// The crafted RAR5 fixtures of testdata/rar/v5 (make_v5.py) and the result rar5.md gives for
// each member: the MD5 of its bytes, which are those unrar 7.00 extracts unless the README
// says otherwise, or the error code. testdata/rar/v5/README describes each case.

#include <crate/core/error.hh>
#include <crate/core/types.hh>

#include <array>

namespace test::rar5_fixtures {

struct row {
    const char* archive;
    const char* member;
    crate::u64 size;      // bytes when the member extracts
    const char* md5;      // nullptr when it fails
    crate::error_code code; // Success when it extracts
};

using crate::error_code;
inline constexpr error_code ok = error_code::Success;

inline constexpr std::array rows{
    row{"v70.rar", "frac.txt", 700000, "47eb91e6fff27a4ede4c792ac2c198eb", ok},
    row{"v70.rar", "compat.txt", 20000, "fa6bb69bcbab0882f79fc3704f22b94a", ok},
    row{"v70.rar", "short70.txt", 1480, "a431ac1112bbbc99da9b3ca4d0c1b939", ok},
    row{"window5.rar", "wrap.txt", 600342, "3d829998bf8532dd3ab163f0b33b3c7d", ok},
    row{"filters5.rar", "filters.bin", 18617, "9cc67343d466ed1ff2976f45858bd5f4", ok},
    row{"solid5.rar", "a.txt", 5000, "6e1a4fe7cbe5d8236ad4b85171be4fa4", ok},
    row{"solid5.rar", "b.txt", 1682, "0b352f2bb54d5368803c871e57a1dc43", ok},
    row{"solid5.rar", "stored.txt", 96, "1519e3b4f92b5728276dd6241154733a", ok},
    row{"solid5.rar", "empty.txt", 0, "d41d8cd98f00b204e9800998ecf8427e", ok},
    row{"solid5.rar", "zero.bin", 0, "d41d8cd98f00b204e9800998ecf8427e", ok},
    row{"solid5.rar", "c.txt", 69, "39976b3745d5a129edf805a42e5ab1db", ok},
    row{"solid5.rar", "d.bin", 600, "d997aa252dd09646363ff06ba29196eb", ok},
    row{"solid5.rar", "e.txt", 5, "2ecdde3959051d913f61b14579ea136d", ok},
    row{"solid5.rar", "f.txt", 5, "1d4a9005d8bc937187f4c086ab5137c2", ok},
    row{"failed5.rar", "gap0.txt", 0, nullptr, error_code::CorruptData},
    row{"failed5.rar", "gap1.txt", 3, "902fbdd2b1df0c4f70b4a5d23525e932", ok},
    row{"failed5.rar", "tables0.txt", 0, nullptr, error_code::CorruptData},
    row{"failed5.rar", "tables1.txt", 3, "b508680bae35614a88cafdb489b17aeb", ok},
    row{"failed5.rar", "baddist0.txt", 0, nullptr, error_code::InvalidMatchDistance},
    row{"failed5.rar", "baddist1.txt", 4, "025e4da7edac35ede583f5e8d51aa7ec", ok},
    row{"failed5.rar", "cut0.txt", 0, nullptr, error_code::InputBufferUnderflow},
    // The first 3 bytes cut0.txt decoded; unrar decodes on past the cut and differs.
    row{"failed5.rar", "cut1.txt", 3, "f8354de67d79a99e880000c5f3cae57d", ok},
    row{"failed5.rar", "after0.txt", 8, "d9a22d7a8178d5b42a8750123cbfe5b1", ok},
    row{"failed5.rar", "after1.txt", 8, "d9a22d7a8178d5b42a8750123cbfe5b1", ok},
    row{"damaged5.rar", "far.bin", 0, nullptr, error_code::InvalidMatchDistance},
    row{"damaged5.rar", "unset.bin", 0, nullptr, error_code::InvalidMatchDistance},
    row{"damaged5.rar", "repeat.bin", 0, nullptr, error_code::InvalidMatchDistance},
    row{"damaged5.rar", "reach.bin", 0, nullptr, error_code::InvalidMatchDistance},
    row{"damaged5.rar", "check.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "size4.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "zerotables.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "notables.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "zerofirst.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "short.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "overrun.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "past64k.bin", 2, "08d6d8834ad9ec87b1dc7ec8148e7a1f", ok},
    row{"damaged5.rar", "past64k1.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "firstrepeat.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "oversubscribed.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "undefined.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "type5.bin", 0, nullptr, error_code::UnsupportedCompression},
    row{"damaged5.rar", "len0.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "len4m.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "pastend.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "reachfilter.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "overlap.bin", 0, nullptr, error_code::CorruptData},
    row{"damaged5.rar", "cut.bin", 0, nullptr, error_code::InputBufferUnderflow},
    row{"limits5.rar", "huge.bin", 0, nullptr, error_code::CorruptData},
    row{"limits5.rar", "nosize.bin", 2093598, "8a9287d4bac133249d98a4f0e8431957", ok},
    row{"limits5.rar", "version2.bin", 0, nullptr, error_code::UnsupportedVersion},
    row{"limits5.rar", "dict66g.bin", 0, nullptr, error_code::UnsupportedVersion},
    row{"limits5.rar", "method6.bin", 8, "734ee4ed5be0e6af22716ee09a3b8b0f", ok},
    row{"bigger5.rar", "small.txt", 3, "900150983cd24fb0d6963f7d28e17f72", ok},
    row{"bigger5.rar", "bigger.txt", 0, nullptr, error_code::CorruptData},
    row{"refused5.rar", "first.txt", 3, "900150983cd24fb0d6963f7d28e17f72", ok},
    row{"refused5.rar", "refused.bin", 0, nullptr, error_code::UnsupportedVersion},
    row{"refused5.rar", "third.txt", 0, nullptr, error_code::InvalidMatchDistance},
    row{"refused5.rar", "after.txt", 2, "b86fc6b051f63d73de262d4c34e3a0a9", ok},
    row{"refused5.rar", "copy.txt", 2, "b86fc6b051f63d73de262d4c34e3a0a9", ok},
    row{"refused5.rar", "large.bin", 0, nullptr, error_code::AllocationLimitExceeded},
    row{"refused5.rar", "fresh.txt", 2, "4170acd6af571e8d0d59fdad999cc605", ok},
    row{"refused5.rar", "near.txt", 2, "4170acd6af571e8d0d59fdad999cc605", ok},
    row{"refused5.rar", "far.txt", 0, nullptr, error_code::InvalidMatchDistance},
    row{"refused5.rar", "zeros.bin", 3, "693e9af84d3dfcc71e640e005bdc5e2e", ok},
    row{"pending5.rar", "one_block_9000.bin", 9000, "b3d2867fb6ea5beb15e5f49cd19c19f2", ok},
    row{"pending5.rar", "sparse_9000.bin", 270030, "9dc05513a723528ad6fbf4c0cefb8b8a", ok},
    row{"pending5.rar", "blocks_90x100.bin", 9000, "b3d2867fb6ea5beb15e5f49cd19c19f2", ok},
    row{"pending5.rar", "late_9000.bin", 74553, "c3a166e18f1b0f6ebe8cb133d7119248", ok},
};

} // namespace test::rar5_fixtures
