cmake_minimum_required(VERSION 3.20)
project(peerblock_archives LANGUAGES C)
if(POLICY CMP0135)
  cmake_policy(SET CMP0135 NEW)
endif()
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
include(FetchContent)
find_package(ZLIB REQUIRED)
# SHA-512 values from the same vcpkg baseline as the application. Only build
# the small C readers. The full 7zip port does not export the C decoder API.
FetchContent_Declare(pb7zip
  URL https://codeload.github.com/ip7z/7zip/tar.gz/26.04
  URL_HASH SHA512=3037cdebf29b1a44e123aee3daec168e8b8ec97b58446c1ba1a54aa1b306d48c2f9fb16bb5ad48ec1cd415e6cd035461cb900de7d848a6bc19a21dd077175935
  SOURCE_SUBDIR no-autobuild)
FetchContent_Declare(pbminizip
  URL https://codeload.github.com/madler/zlib/tar.gz/v1.3.2
  URL_HASH SHA512=16fea4df307a68cf0035858abe2fd550250618a97590e202037acd18a666f57afc10f8836cbbd472d54a0e76539d0e558cb26f059d53de52ff90634bbf4f47d4
  SOURCE_SUBDIR no-autobuild)
FetchContent_MakeAvailable(pb7zip pbminizip)
# The SDK's x86 path casts packed archive bytes to aligned integer pointers.
# Select its portable byte readers instead. Never edit the downloaded tree.
set(seven "${CMAKE_CURRENT_BINARY_DIR}/decoder")
file(COPY "${pb7zip_SOURCE_DIR}/C/" DESTINATION "${seven}"
     FILES_MATCHING PATTERN "*.c" PATTERN "*.h" PATTERN "CpuArch.h" EXCLUDE)
file(READ "${pb7zip_SOURCE_DIR}/C/CpuArch.h" arch)
string(REPLACE "#define MY_CPU_LE_UNALIGN" "#undef MY_CPU_LE_UNALIGN" arch "${arch}")
file(CONFIGURE OUTPUT "${seven}/CpuArch.h" CONTENT "${arch}" @ONLY)
set(zip "${pbminizip_SOURCE_DIR}/contrib/minizip")
add_library(pbarchives STATIC "${zip}/unzip.c" "${zip}/ioapi.c")
foreach(unit 7zArcIn 7zBuf 7zBuf2 7zCrc 7zCrcOpt 7zDec 7zFile 7zStream Bcj2 Bra Bra86 BraIA64 CpuArch Delta Lzma2Dec LzmaDec)
  target_sources(pbarchives PRIVATE "${seven}/${unit}.c")
endforeach()
target_compile_definitions(pbarchives PRIVATE Z7_EXTRACT_ONLY NOCRYPT NOUNCRYPT)
target_include_directories(pbarchives PUBLIC "${seven}" "${zip}")
target_link_libraries(pbarchives PUBLIC ZLIB::ZLIB)
if(MSVC)
  install(TARGETS pbarchives ARCHIVE DESTINATION lib)
  install(DIRECTORY "${seven}/" DESTINATION include/pbarchives FILES_MATCHING PATTERN "*.h")
  install(FILES "${zip}/unzip.h" "${zip}/ioapi.h" "${zip}/ints.h" DESTINATION include/pbarchives)
  install(FILES "${pbminizip_SOURCE_DIR}/LICENSE" "${zip}/LICENSE.Info-Zip" "${pb7zip_SOURCE_DIR}/DOC/License.txt" DESTINATION share/pbarchives)
endif()
