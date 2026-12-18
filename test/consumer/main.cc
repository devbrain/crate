#include <crate/core/types.hh>
#include <crate/formats/cab.hh>

#ifdef BSTREAM_WITH_BOOST_PFR
#error "bstream settings leaked to Crate consumers"
#endif

int main() {
    crate::byte_vector cab(36);
    cab[0] = 'M';
    cab[1] = 'S';
    cab[2] = 'C';
    cab[3] = 'F';
    cab[8] = cab[16] = 36;
    cab[24] = 3;
    cab[25] = 1;
    const auto archive = crate::cab_archive::open(cab);
    return archive && (*archive)->files().empty() ? 0 : 1;
}
