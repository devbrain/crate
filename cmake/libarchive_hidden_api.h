/* Included first in every source file of the static libarchive Crate links. libarchive's
 * build defines __LIBARCHIVE_ENABLE_VISIBILITY for its whole directory, which gives its API
 * default visibility; undefined here, before archive.h is read, the API stays hidden like
 * the rest of the library. Forced includes are read after every -D and -U, whatever their
 * order on the command line. */
#undef __LIBARCHIVE_ENABLE_VISIBILITY
