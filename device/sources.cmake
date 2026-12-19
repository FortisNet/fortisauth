set(crypto "${CMAKE_CURRENT_LIST_DIR}/../third_party/crypto")
set(sqi "${crypto}/sqisign")
file(GLOB_RECURSE sqi_sources CONFIGURE_DEPENDS "${sqi}/src/*.c")
add_library(fortisauth_sqi OBJECT ${sqi_sources})
target_compile_definitions(fortisauth_sqi PRIVATE NDEBUG ENABLE_SIGN HAVE_UINT128 RADIX_64
  SQISIGN_BUILD_TYPE_REF SQISIGN_GF_IMPL_REF SQISIGN_VARIANT=p664_17 RANDOMBYTES_SYSTEM)
foreach(dir include src/common/generic/include src/ec/ref/include src/gf/ref/include
  src/gf/ref/p664_17/include src/hd/ref/include src/id2iso/ref/include src/mp/ref/include
  src/nistapi/p664_17 src/precomp/ref/p664_17/include src/quaternion/ref/include
  src/quaternion/ref/lvlx/internal_quaternion_headers src/signature/ref/include src/verification/ref/include)
  target_include_directories(fortisauth_sqi PRIVATE "${sqi}/${dir}")
endforeach()
