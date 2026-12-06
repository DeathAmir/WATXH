#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>
#include <stdexcept>
#include <algorithm>

namespace w {
using B = std::vector<unsigned char>;
constexpr int ROUNDS = 600000;
constexpr const char* MARK = "WAT!XH/1";
const std::array<std::string,16> an={"hollow","winter","mother","static","buried","pale","nameless","hunger","velvet","window","hollowing","drowned","faceless","midnight","broken","silent"};
const std::array<std::string,16> av={"remembers","swallows","waits","dreams","forgets","listens","opens","bleeds","follows","watches","awakens","counts","devours","returns","whispers","sleeps"};
const std::array<std::string,16> dn={"keeper","mercy","lantern","garden","witness","morning","shelter","promise","tyrant","shadow","winter","hunger","judge","fire","silence","dawn"};
const std::array<std::string,16> dv={"protects","forgives","guides","restores","remembers","awakens","heals","endures","consumes","betrays","divides","corrupts","condemns","burns","abandons","returns"};
B read(const std::string&p){std::ifstream f(p,std::ios::binary);if(!f)throw std::runtime_error("cannot open input");return B(std::istreambuf_iterator<char>(f),{});}
void write(const std::string&p,const B&b){std::ofstream f(p,std::ios::binary);if(!f)throw std::runtime_error("cannot write output");f.write(reinterpret_cast<const char*>(b.data()),static_cast<std::streamsize>(b.size()));if(!f)throw std::runtime_error("write failed");}
void put32(B&b,uint32_t x){for(int i=3;i>=0;--i)b.push_back(static_cast<unsigned char>(x>>(i*8)));}
uint32_t get32(const B&b,size_t&p){if(p+4>b.size())throw std::runtime_error("truncated envelope");uint32_t x=0;for(int i=0;i<4;++i)x=(x<<8)|b[p++];return x;}
B pack(const B&in){B x={'W','X','I','1'};put32(x,static_cast<uint32_t>(in.size()));x.insert(x.end(),in.begin(),in.end());return x;}
B unpack(const B&x){if(x.size()<8||std::string(x.begin(),x.begin()+4)!="WXI1")throw std::runtime_error("invalid intermediate envelope");size_t p=4;auto n=get32(x,p);if(n!=x.size()-p)throw std::runtime_error("length mismatch");return B(x.begin()+static_cast<std::ptrdiff_t>(p),x.end());}
std::string hx(const unsigned char*p,size_t n){static const char*d="0123456789abcdef";std::string s;for(size_t i=0;i<n;++i){s+=d[p[i]>>4];s+=d[p[i]&15];}return s;}
B uh(const std::string&s){if(s.size()%2)throw std::runtime_error("bad hex");B b;for(size_t i=0;i<s.size();i+=2){auto c=[](char x){if(x>='0'&&x<='9')return x-'0';if(x>='a'&&x<='f')return x-'a'+10;if(x>='A'&&x<='F')return x-'A'+10;return -1;};int a=c(s[i]),z=c(s[i+1]);if(a<0||z<0)throw std::runtime_error("bad hex");b.push_back(static_cast<unsigned char>((a<<4)|z));}return b;}
std::string ask(){std::string s;std::cout<<"Passphrase: ";std::getline(std::cin,s);if(s.empty())throw std::runtime_error("empty passphrase");return s;}
B derive(const std::string&p,const B&s){B k(32);if(PKCS5_PBKDF2_HMAC(p.data(),static_cast<int>(p.size()),s.data(),static_cast<int>(s.size()),ROUNDS,EVP_sha256(),32,k.data())!=1)throw std::runtime_error("KDF failed");return k;}
struct Z{B c,t;};
Z enc(const B&p,const B&k,const B&n){EVP_CIPHER_CTX*x=EVP_CIPHER_CTX_new();if(!x)throw std::runtime_error("ctx failed");Z z;z.c.resize(p.size()+16);int a=0,b=0;bool ok=EVP_EncryptInit_ex(x,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)==1&&EVP_CIPHER_CTX_ctrl(x,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(n.size()),nullptr)==1&&EVP_EncryptInit_ex(x,nullptr,nullptr,k.data(),n.data())==1&&EVP_EncryptUpdate(x,z.c.data(),&a,p.data(),static_cast<int>(p.size()))==1;b=a;ok=ok&&EVP_EncryptFinal_ex(x,z.c.data()+b,&a)==1;b+=a;z.c.resize(static_cast<size_t>(b));z.t.resize(16);ok=ok&&EVP_CIPHER_CTX_ctrl(x,EVP_CTRL_GCM_GET_TAG,16,z.t.data())==1;EVP_CIPHER_CTX_free(x);if(!ok)throw std::runtime_error("encryption failed");return z;}
B dec(const B&c,const B&t,const B&k,const B&n){EVP_CIPHER_CTX*x=EVP_CIPHER_CTX_new();if(!x)throw std::runtime_error("ctx failed");B o(c.size()+16);int a=0,b=0;bool ok=EVP_DecryptInit_ex(x,EVP_aes_256_gcm(),nullptr,nullptr,nullptr)==1&&EVP_CIPHER_CTX_ctrl(x,EVP_CTRL_GCM_SET_IVLEN,static_cast<int>(n.size()),nullptr)==1&&EVP_DecryptInit_ex(x,nullptr,nullptr,k.data(),n.data())==1&&EVP_DecryptUpdate(x,o.data(),&a,c.data(),static_cast<int>(c.size()))==1;b=a;ok=ok&&EVP_CIPHER_CTX_ctrl(x,EVP_CTRL_GCM_SET_TAG,static_cast<int>(t.size()),const_cast<unsigned char*>(t.data()))==1&&EVP_DecryptFinal_ex(x,o.data()+b,&a)==1;b+=a;EVP_CIPHER_CTX_free(x);if(!ok)throw std::runtime_error("authentication failed: wrong passphrase or altered document");o.resize(static_cast<size_t>(b));return o;}
std::string phrase(const B&b,bool dark){const auto&n=dark?an:dn;const auto&v=dark?av:dv;std::string s;for(auto x:b){if(!s.empty())s+=' ';s+="The "+n[x>>4]+" "+v[x&15]+".";}return s;}
B parse(const std::string&s,bool dark){const auto&n=dark?an:dn;const auto&v=dark?av:dv;B b;size_t p=0;while(p<s.size()){while(p<s.size()&&(s[p]==' '||s[p]=='\n'||s[p]=='\r'||s[p]=='\t'))++p;if(p==s.size())break;if(s.compare(p,4,"The ")!=0)throw std::runtime_error("bad sentence token");p+=4;auto q=s.find(' ',p);if(q==std::string::npos)throw std::runtime_error("truncated sentence");auto a=s.substr(p,q-p);p=q+1;q=s.find('.',p);if(q==std::string::npos)throw std::runtime_error("missing sentence stop");auto z=s.substr(p,q-p);p=q+1;auto i=std::find(n.begin(),n.end(),a),j=std::find(v.begin(),v.end(),z);if(i==n.end()||j==v.end())throw std::runtime_error("unknown token");b.push_back(static_cast<unsigned char>((static_cast<unsigned>(i-n.begin())<<4)|static_cast<unsigned>(j-v.begin())));}return b;}
std::string fld(const std::string&d,const std::string&k){auto p=d.find(k+"=");if(p==std::string::npos)throw std::runtime_error("missing metadata");p+=k.size()+1;auto e=d.find('\n',p);return d.substr(p,e-p);}
void encrypt(const std::string&i,const std::string&o){B raw=read(i);if(raw.size()>0xffffffffu)throw std::runtime_error("v1 input limit exceeded");B s(16),n(12);if(RAND_bytes(s.data(),16)!=1||RAND_bytes(n.data(),12)!=1)throw std::runtime_error("random generator failed");B k=derive(ask(),s);auto z=enc(pack(raw),k,n);std::string d=std::string(MARK)+"\nKDF=PBKDF2-HMAC-SHA256\nITERATIONS="+std::to_string(ROUNDS)+"\nSALT="+hx(s.data(),s.size())+"\nNONCE="+hx(n.data(),n.size())+"\nTAG="+hx(z.t.data(),z.t.size())+"\nPAYLOAD_BYTES="+std::to_string(z.c.size())+"\nKEY_ID="+hx(s.data(),8)+"\n\n[THE_ABYSS]\n"+phrase(z.c,true)+"\n\n[THE_DUALITY]\n"+phrase(z.c,false)+"\n";write(o,B(d.begin(),d.end()));OPENSSL_cleanse(k.data(),k.size());std::cout<<"WAT!XH written: "<<o<<"\n";}
void decrypt(const std::string&i,const std::string&o){B f=read(i);std::string d(f.begin(),f.end());if(d.rfind(std::string(MARK)+"\n",0)!=0)throw std::runtime_error("not WAT!XH v1");auto p=d.find("[THE_ABYSS]\n"),q=d.find("\n\n[THE_DUALITY]");if(p==std::string::npos||q==std::string::npos)throw std::runtime_error("missing prose section");B c=parse(d.substr(p+12,q-(p+12)),true);if(c.size()!=std::stoull(fld(d,"PAYLOAD_BYTES")))throw std::runtime_error("payload length mismatch");B s=uh(fld(d,"SALT")),n=uh(fld(d,"NONCE")),t=uh(fld(d,"TAG")),k=derive(ask(),s);B raw=unpack(dec(c,t,k,n));write(o,raw);OPENSSL_cleanse(k.data(),k.size());std::cout<<"Restored: "<<o<<"\n";}
}
int main(int c,char**v){try{if(c!=4){std::cerr<<"WAT!XH // THE TWO TESTAMENTS\nwatxh encrypt <input> <output.watxh>\nwatxh decrypt <input.watxh> <output>\n";return 2;}std::string op=v[1];if(op=="encrypt")w::encrypt(v[2],v[3]);else if(op=="decrypt")w::decrypt(v[2],v[3]);else throw std::runtime_error("unknown operation");return 0;}catch(const std::exception&e){std::cerr<<"[WAT!XH] "<<e.what()<<"\n";return 1;}}