#include <cstdlib>
#include <filesystem>
#include <iostream>

#include "runtime/wake_on_lan.h"

using namespace crossdesk::wake_on_lan;

namespace {
void Expect(bool condition, const char* message) {
  if (!condition) {
    std::cerr << message << '\n';
    std::exit(1);
  }
}
}  // namespace

int main() {
  Expect(NormalizeMac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff", "dash MAC");
  Expect(NormalizeMac(" aabb.ccdd.eeff ") == "aa:bb:cc:dd:ee:ff", "dotted MAC");
  Expect(NormalizeMac("aa:bb:cc:dd:ee:ff") == "aa:bb:cc:dd:ee:ff", "plain MAC");
  Expect(!NormalizeMac("aa:bb:cc:dd:ee") && !NormalizeMac("aa:bb:cc:dd:ee:fg") &&
             !NormalizeMac("aa:bb:cc:dd:ee:ff:00") && !NormalizeMac(""),
         "invalid MAC accepted");
  Expect(NormalizeAgentId(" 123 456 789 ") == "123456789", "spaced agent ID");
  Expect(!NormalizeAgentId("C-123") && !NormalizeAgentId("") && !NormalizeAgentId("12a"),
         "invalid agent ID accepted");
  Expect(!Normalize({"aa:bb:cc:dd:ee:ff", "123456789", ""}), "empty key accepted");

  // Same vector as the OpenWrt agent's TestWakeMACVector.
  const Target target{"aa:bb:cc:dd:ee:ff", "123456789", "secret-key"};
  const std::string nonce = "000102030405060708090a0b0c0d0e0f";
  const auto request = BuildRequest(target, "wol-1", 1700000000, nonce);
  Expect(request["auth"] ==
             "88056c980cb4c8f93b9e5cafb111f62ecd22a100b1e25c1a97b293608e654fae",
         "HMAC differs from the agent");
  Expect(request["type"] == "wol_wake" && request["request_id"] == "wol-1" &&
             request["agent_id"] == "123456789" && request["mac"] == target.mac &&
             request["ts"] == 1700000000 && request["nonce"] == nonce &&
             !request.contains("key"),
         "request fields");
  Expect(Nonce().size() == 32 && Nonce() != Nonce(), "nonce");

  const auto directory = std::filesystem::temp_directory_path() / "crossdesk_wake_on_lan_test";
  std::filesystem::remove_all(directory);
  std::filesystem::create_directories(directory);
  const auto path = directory / "wake_on_lan.json";
  Store store;
  Expect(store.Load(path) && !store.Find("111111111"), "missing file");
  store.Set("111111111", target);
  store.Set("222222222", {"00:11:22:33:44:55", "987654321", "other"});
  store.Erase("222222222");
  Expect(store.Save(), "save");
  Store loaded;
  Expect(loaded.Load(path), "load");
  const auto saved = loaded.Find("111111111");
  Expect(saved && saved->mac == target.mac && saved->agent_id == target.agent_id &&
             saved->key == target.key && !loaded.Find("222222222"),
         "saved target");
  Expect(loaded.Suggested().agent_id == "987654321" && loaded.Suggested().key == "other" &&
             loaded.Suggested().mac.empty(),
         "suggested agent");
#ifndef _WIN32
  Expect((std::filesystem::status(path).permissions() &
          (std::filesystem::perms::group_all | std::filesystem::perms::others_all)) ==
             std::filesystem::perms::none,
         "settings file readable by others");
#endif
  std::filesystem::remove_all(directory);
  std::cout << "wake_on_lan_test passed\n";
  return 0;
}
