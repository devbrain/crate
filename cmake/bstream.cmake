# Binary readers and writers (header-only C++20).
include_guard(GLOBAL)

set(NEUTRINO_BSTREAM_VERSION "21e1926687b26732b1a39d4d865d5d4e761177e7" CACHE STRING "lib_bstream revision")

function(neutrino_fetch_bstream)
    if(TARGET neutrino::bstream)
        return()
    endif()

    include(FetchContent)
    # Keep reflection opt-in for consumers that only need binary I/O.
    if(NOT DEFINED BSTREAM_WITH_BOOST_PFR)
        set(BSTREAM_WITH_BOOST_PFR OFF)
    endif()
    FetchContent_Declare(bstream
        GIT_REPOSITORY https://github.com/devbrain/lib_bstream.git
        GIT_TAG "${NEUTRINO_BSTREAM_VERSION}"
    )
    FetchContent_MakeAvailable(bstream)
endfunction()
