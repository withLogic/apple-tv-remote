cmake_minimum_required(VERSION 3.16)
project(apple_tv_remote VERSION 1.0.0 LANGUAGES CXX)
set(ATV_RELEASE_VERSION "${PROJECT_VERSION}-rc.1")
set(ATV_VITA_VERSION "01.00")
option(ATV_DEBUG_SYMBOLS "Include debug symbols in the local Vita ELF for crash analysis" OFF)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(CMAKE_SYSTEM_NAME STREQUAL "Vita")
  set(VITA ON)
endif()
add_library(atv STATIC src/codec.cpp src/crypto.cpp src/client.cpp src/discovery.cpp src/rti.cpp src/media.cpp src/airplay.cpp)
target_include_directories(atv PUBLIC include)
target_compile_options(atv PRIVATE -Wall -Wextra)
if(VITA)
  if(ATV_DEBUG_SYMBOLS)
    target_compile_options(atv PRIVATE -g)
  endif()
  target_link_libraries(atv PUBLIC crypto sodium SceNet_stub SceNetCtl_stub SceLibKernel_stub)
  include("$ENV{VITASDK}/share/vita.cmake" REQUIRED)
  add_executable(vita-atv src/vita.cpp src/artwork.cpp)
  if(ATV_DEBUG_SYMBOLS)
    target_compile_options(vita-atv PRIVATE -g)
  endif()
  target_compile_definitions(vita-atv PRIVATE ATV_VERSION="${ATV_RELEASE_VERSION}")
  target_include_directories(vita-atv PRIVATE third_party/picojson)
  target_link_libraries(vita-atv PRIVATE atv vita2d pthread SceGxm_stub SceDisplay_stub SceCtrl_stub SceTouch_stub SceIme_stub ScePgf_stub ScePvf_stub SceCommonDialog_stub SceSysmodule_stub SceAppMgr_stub SceIofilemgr_stub freetype bz2 png jpeg curl ssl crypto zstd z SceRtc_stub SceSysmem_stub SceKernelThreadMgr_stub SceKernelModulemgr_stub SceProcessmgr_stub SceLibKernel_stub SceNet_stub SceNetCtl_stub SceSysmodule_stub m)
  file(GLOB fallback_artwork RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}" CONFIGURE_DEPENDS assets/apps/*.png assets/apps/system/*.png)
  set(fallback_files)
  foreach(asset IN LISTS fallback_artwork)
    list(APPEND fallback_files FILE "${asset}" "${asset}")
  endforeach()
  vita_create_self(eboot.bin vita-atv UNSAFE)
  vita_create_vpk(apple-tv-remote.vpk ATVR00001 eboot.bin VERSION "${ATV_VITA_VERSION}" NAME "Apple TV Remote"
    ${fallback_files}
    FILE assets/ui/cross.png assets/ui/cross.png
    FILE assets/ui/circle.png assets/ui/circle.png
    FILE assets/ui/square.png assets/ui/square.png
    FILE assets/ui/triangle.png assets/ui/triangle.png
    FILE assets/certs/cacert.pem assets/certs/cacert.pem
    FILE assets/fonts/Inter-Regular.ttf assets/fonts/Inter-Regular.ttf
    FILE assets/fonts/Inter-Medium.ttf assets/fonts/Inter-Medium.ttf
    FILE assets/fonts/Inter-OFL.txt licenses/Inter-OFL.txt
    FILE assets/apps/LICENSE.txt licenses/Simple-Icons-LICENSE.txt
    FILE assets/apps/NOTICE.txt licenses/Simple-Icons-NOTICE.txt
    FILE third_party/picojson/picojson.h licenses/picojson-LICENSE.txt
    FILE assets/icon0.png sce_sys/icon0.png
    FILE assets/pic0.png sce_sys/pic0.png
    FILE sce_sys/manual/001.png sce_sys/manual/001.png
    FILE assets/livearea/contents/template.xml sce_sys/livearea/contents/template.xml
    FILE assets/livearea/contents/bg0.png sce_sys/livearea/contents/bg0.png
    FILE assets/livearea/contents/frame1.png sce_sys/livearea/contents/frame1.png
    FILE licenses/AppleTV-Remote-LICENSE.txt licenses/AppleTV-Remote-LICENSE.txt
    FILE licenses/AppleTV-Remote-NOTICE.txt licenses/AppleTV-Remote-NOTICE.txt
    FILE THIRD_PARTY_NOTICES.md licenses/THIRD_PARTY_NOTICES.md
    FILE licenses/pyatv-LICENSE.txt licenses/pyatv-LICENSE.txt)
else()
  find_package(OpenSSL REQUIRED)
  target_link_libraries(atv PUBLIC OpenSSL::Crypto)
  if(WIN32)
    target_link_libraries(atv PUBLIC ws2_32)
  endif()
  add_executable(atv-cli src/cli.cpp)
  target_link_libraries(atv-cli PRIVATE atv)
  enable_testing()
  add_executable(atv-tests tests/test.cpp)
  target_link_libraries(atv-tests PRIVATE atv)
  add_test(NAME protocol COMMAND atv-tests)
  add_executable(discovery-tests tests/discovery.cpp)
  target_link_libraries(discovery-tests PRIVATE atv)
  add_test(NAME discovery COMMAND discovery-tests)
  add_executable(artwork-tests tests/artwork.cpp src/artwork.cpp)
  target_include_directories(artwork-tests PRIVATE third_party/picojson)
  target_link_libraries(artwork-tests PRIVATE atv)
  add_test(NAME artwork COMMAND artwork-tests)
  add_executable(airplay-tests tests/airplay.cpp)
  target_link_libraries(airplay-tests PRIVATE atv)
  add_test(NAME airplay COMMAND airplay-tests)
endif()
