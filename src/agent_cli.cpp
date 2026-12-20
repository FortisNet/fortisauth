#include "fortisauth/agent_lease.hpp"
#include <iostream>
#include <curl/curl.h>
#include <sstream>
#include <ctime>
#include <openssl/crypto.h>
#include <unistd.h>
#include <sys/stat.h>

namespace agent=fortis::auth::agent;
namespace {
size_t append(char* bytes,size_t size,size_t count,void* storage) noexcept {
  auto& output=*static_cast<std::string*>(storage);
  if(size!=1 || count>4096-output.size())return 0;
  try {output.append(bytes,count);return count;} catch(...) {return 0;}
}
// Lab transport cannot follow redirects, consult a proxy or leave loopback.
std::string exchange_local(const std::string& body,std::string_view port) {
  unsigned number=0;
  auto [last,ec]=std::from_chars(port.data(),port.data()+port.size(),number);
  if(ec!=std::errc{} || last!=port.data()+port.size() || number<1024 || number>65535)
    throw std::invalid_argument("invalid lab port");
  const auto url="http://127.0.0.1:"+std::to_string(number)+"/v1/agents/authorize";
  std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> c(curl_easy_init(),curl_easy_cleanup);
  std::unique_ptr<curl_slist,decltype(&curl_slist_free_all)> headers(
      curl_slist_append(nullptr,"Content-Type: application/json"),curl_slist_free_all);
  std::string token;
  long status=0;
  if(!c || !headers || !curl_slist_append(headers.get(),"Accept: text/plain") ||
     curl_easy_setopt(c.get(),CURLOPT_URL,url.c_str()) ||
     curl_easy_setopt(c.get(),CURLOPT_PROXY,"") ||
     curl_easy_setopt(c.get(),CURLOPT_TIMEOUT_MS,5000L) ||
     curl_easy_setopt(c.get(),CURLOPT_HTTPHEADER,headers.get()) ||
     curl_easy_setopt(c.get(),CURLOPT_POSTFIELDS,body.c_str()) ||
     curl_easy_setopt(c.get(),CURLOPT_WRITEFUNCTION,append) ||
     curl_easy_setopt(c.get(),CURLOPT_WRITEDATA,&token) ||
     curl_easy_perform(c.get()) || curl_easy_getinfo(c.get(),CURLINFO_RESPONSE_CODE,&status) || status!=200)
    throw std::runtime_error("local authorization failed");
  return token;
}
using Key=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
// The headless runner passes an anonymous pipe connected to its key service.
// No private material in environment variables, arguments, output or files.
Key key() {
  struct stat st{};
  if(fstat(3,&st) || (!S_ISFIFO(st.st_mode) && !S_ISSOCK(st.st_mode)))
    throw std::runtime_error("expected key service on fd 3");
  struct Secret {
    std::array<unsigned char,32> bytes{};
    ~Secret(){OPENSSL_cleanse(bytes.data(),bytes.size());}
  } seed;
  for(size_t offset=0;offset<seed.bytes.size();) {
    auto n=read(3,seed.bytes.data()+offset,seed.bytes.size()-offset);
    if(n<0 && errno==EINTR)continue;
    if(n<=0)throw std::runtime_error("missing key");
    offset+=size_t(n);
  }
  close(3);
  Key result(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,seed.bytes.data(),32),EVP_PKEY_free);
  if(!result)throw std::runtime_error("key unavailable");
  return result;
}
std::array<unsigned char,32> parse(std::string_view hex) {
  std::array<unsigned char,32> out{};
  if(hex.size()!=64)throw std::invalid_argument("pin length");
  for(size_t i=0;i<32;++i){
    auto part=hex.substr(2*i,2);
    auto [end,error]=std::from_chars(part.data(),part.data()+2,out[i],16);
    if(error!=std::errc{} || end!=part.data()+2)throw std::invalid_argument("pin");
  }
  return out;
}
}
int main(int argc,char** argv) try {
  std::string_view cmd=argc>1?argv[1]:"";
  if(cmd=="challenge" && argc==2) {
    std::cout<<agent::challenge()<<'\n';return 0;
  }
  const bool lease=cmd=="lease" || cmd=="inspect-lease";
  if((cmd=="inspect" || cmd=="inspect-lease") && argc==7) {
    const agent::Request req{argv[3],argv[4],argv[5],argv[6]};
    std::array<char,4098> jwt{};
    if(!std::cin.getline(jwt.data(),jwt.size()))return 1;
    // Inspection only. Enforcement requires the SDK's shared replay store.
    if(lease ? !agent::inspect_lease(jwt.data(),parse(argv[2]),req,std::time(nullptr)) : !agent::inspect(jwt.data(),parse(argv[2]),req,std::time(nullptr)))return 1;
    std::cout<<R"({"valid":true,"consumed":false})"<<'\n';return 0;
  }
  if((cmd=="renew" && argc==5) || (cmd=="register" && argc==2) || (cmd=="prove" && argc==5) || ((cmd=="authorize" || cmd=="lease") && (argc==6 || argc==7))) {
    auto private_key=key();
    std::array<unsigned char,32> pub{};
    size_t n=pub.size();
    if(EVP_PKEY_get_raw_public_key(private_key.get(),pub.data(),&n)!=1 || n!=pub.size())return 1;
    const auto id=agent::hex(pub);
    if(cmd=="register") {
      std::cout<<R"({"identity":")"<<id<<R"(","version":1})"<<'\n';return 0;
    }
    const auto sign=[&](std::string_view input){
      std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
      agent::Signature sig{};
      size_t size=sig.size();
      if(!ctx || EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,private_key.get())!=1 ||
          EVP_DigestSign(ctx.get(),sig.data(),&size,reinterpret_cast<const unsigned char*>(input.data()),input.size())!=1 ||
          size!=sig.size())throw std::runtime_error("signature failed");
      return sig;
    };
    if(cmd=="renew"){
      if(isatty(STDOUT_FILENO))throw std::runtime_error("private pipe required");
      const auto issuer=parse(argv[3]);
      std::array<char,131> line{};
      while(std::cin.getline(line.data(),line.size())){
        std::string_view fields(line.data());
        if(fields.size()!=129 || fields[64]!=' ')return 1;
        const agent::Request req{id,"vpn.connect",argv[2],std::string(fields.substr(65))};
        const auto previous=fields.substr(0,64);
        auto signature=agent::hex(sign(agent::renewal_message(req,previous)));
        std::ostringstream json;
        json<<R"({"identity":")"<<id<<R"(","operation":"vpn.connect","region":")"<<req.region
            <<R"(","nonce":")"<<req.nonce<<R"(","previous":")"<<previous
            <<R"(","lease":true,"signature":")"<<signature<<R"("})";
        auto token=exchange_local(json.str(),argv[4]);
        if(!agent::inspect_lease(token,issuer,req,std::time(nullptr),previous))return 1;
        std::cout<<token<<std::endl;
      }
      return std::cin.eof()?0:1;
    }
    const agent::Request req{id,argv[2],argv[3],argv[4]};
    const auto proof=agent::hex(sign(lease?agent::lease_message(req):req.message()));
    std::ostringstream json;
    json<<R"({"identity":")"<<id<<R"(","operation":")"<<req.operation<<R"(","region":")"
        <<req.region<<R"(","nonce":")"<<req.nonce<<R"(","signature":")"<<proof<<"\"" <<(lease?",\"lease\":true}":"}");
    if(cmd=="prove")std::cout<<json.str()<<'\n';
    else {
      if(isatty(STDOUT_FILENO))throw std::runtime_error("pipe the token to the resource");
      const auto issuer=parse(argv[5]);
      const auto token=exchange_local(json.str(),argc==7?argv[6]:"8780");
      if(lease ? !agent::inspect_lease(token,issuer,req,std::time(nullptr)) : !agent::inspect(token,issuer,req,std::time(nullptr)))return 1;
      std::cout<<token<<'\n';
    }
    return 0;
  }
  std::cerr<<"fortisauth-agent register | renew REGION ISSUER PORT | challenge | prove OP REGION NONCE | authorize/lease OP REGION NONCE ISSUER [PORT] | inspect/inspect-lease ISSUER ID OP REGION NONCE\n";
  return 2;
} catch(const std::exception& e) {
  std::cerr<<e.what()<<'\n';return 1;
}
