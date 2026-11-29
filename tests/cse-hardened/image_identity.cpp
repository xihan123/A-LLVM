#include "cse_region.h"
extern "C" void image_identity_check(const void* anchor) {
  ndkp_cse_recheck_image_v1(anchor);
}
extern "C" void image_register_check(const ndkp_cse::ModuleV1* module) {
  ndkp_cse_register_module_v1(module, module);
}
