// Private regtest experiment. No custody, settlement, or production policy.
#ifndef BITCOIN_CONSENSUS_ASTRA_SPOT_MATCH_H
#define BITCOIN_CONSENSUS_ASTRA_SPOT_MATCH_H

#include <consensus/astra_spot.h>

#include <openssl/evp.h>

#include <array>
#include <charconv>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace Consensus::AstraMatch {
using AstraSpot::Hex;
using AstraSpot::IsHex64;
using std::string_view;
using U = uint64_t;

constexpr int WINDOW{8};
constexpr size_t MAX_BLOCK{16};
constexpr size_t MAX_ALL{WINDOW * MAX_BLOCK};
constexpr U PRICE_CEILING{1'000'000}, LOT_CEILING{64};
constexpr std::array<string_view, 2> ACCOUNTS{"maker","taker"};
// Disposable, widely-known fixture keys only. This is not a production registry.
constexpr std::array<string_view, 2> KEYS{
    "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
    "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"};

inline std::string Digest(string_view tag, string_view body)
{
    std::array<unsigned char, 32> out{};
    CSHA256 sha;
    const unsigned char zero{0};
    sha.Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size()).Write(&zero, 1)
        .Write(reinterpret_cast<const unsigned char*>(body.data()), body.size()).Finalize(out.data());
    return Hex(out);
}

inline std::string Domain(string_view genesis, string_view anchor, int prior_height)
{
    std::string cfg{"{\"activation_height\":" + std::to_string(prior_height) + ",\"anchor\":\""};
    cfg += anchor;
    cfg += "\",\"balances\":[{\"account\":\"maker\",\"amount\":9,\"asset\":\"G\"},{\"account\":\"maker\",\"amount\":999,\"asset\":\"BTC\"},{\"account\":\"taker\",\"amount\":9,\"asset\":\"G\"},{\"account\":\"taker\",\"amount\":999,\"asset\":\"BTC\"}],\"instruments\":[{\"base\":\"G\",\"quote\":\"BTC\",\"symbol\":\"G/BTC\"}],\"keyring\":{\"maker\":\"";
    cfg += KEYS[0];
    cfg += "\",\"taker\":\"";
    cfg += KEYS[1];
    cfg += "\"},\"native_genesis\":\"";
    cfg += genesis;
    cfg += "\",\"network\":\"regtest:native-match-fixture\",\"rules\":\"consensus-spot-regtest-v1\",\"v\":1}";
    return Digest("QWEN/SPOT/DOMAIN/V1", cfg);
}

inline int Nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}
template <size_t N> bool Unhex(string_view s, std::array<unsigned char,N>& out)
{
    if (s.size() != 2*N) return false;
    for (size_t j{0}; j<N; ++j) {
        int a{Nibble(s[2*j])}, b{Nibble(s[2*j+1])};
        if (a < 0 || b < 0) return false;
        out[j] = static_cast<unsigned char>(16*a+b);
    }
    return true;
}
inline bool VerifySignature(int i, string_view signature, std::string_view prefix)
{
    std::array<unsigned char,32> pk{};
    std::array<unsigned char,64> sig{};
    if (!Unhex(KEYS[i],pk) || !Unhex(signature,sig)) return false;
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>
        key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,nullptr,pk.data(),pk.size()),EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if (!key || !ctx || EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,key.get()) != 1) return false;
    constexpr char tag[]{"QWEN/SPOT/ORDER/V1"};
    std::string msg(tag, sizeof(tag));
    msg += prefix;
    msg += ",\"v\":1}";
    return EVP_DigestVerify(ctx.get(),sig.data(),sig.size(),reinterpret_cast<const unsigned char*>(msg.data()),msg.size()) == 1;
}

inline bool Token(string_view t)
{
    const auto alnum{[](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }};
    return !t.empty() && t.size() <= 96 && alnum(t.front()) &&
        std::all_of(t.begin(),t.end(),[&](char c){return alnum(c) || string_view{"_./:@-"}.find(c) != string_view::npos;});
}

class Parse {
public:
    string_view rest;
    explicit Parse(string_view input): rest{input} {}
    bool Take(string_view part) {
        if (!rest.starts_with(part)) return false;
        rest.remove_prefix(part.size()); return true;
    }
    bool Text(string_view& out) {
        auto q{rest.find('"')};
        if (q == string_view::npos) return false;
        out=rest.substr(0,q); rest.remove_prefix(q+1); return true;
    }
    bool Int(U& val) {
        const auto end{rest.find_first_not_of("0123456789")};
        if (!end || end==string_view::npos || (end>1 && rest.front()=='0')) return false;
        auto [last, ec]{std::from_chars(rest.data(),rest.data()+end,val)};
        if (ec!=std::errc{} || last!=rest.data()+end || val>0x7fffffffffffffffULL) return false;
        rest.remove_prefix(end); return true;
    }
};

enum class Time {GTC,IOC,FOK};
enum class Status {OPEN,CANCELED,FILLED};
struct Intent {
    int account{};
    U nonce{}, limit{}, qty{};
    bool buy{}, stop{}, post{};
    Time tif{Time::GTC};
    std::string oid;
};

inline bool Decode(string_view raw, string_view domain, int height, Intent& o)
{
    if (raw.size() > AstraSpot::MAX_ORDER) return false;
    Parse p(raw);
    string_view name, oid, sig;
    if (!p.Take("{\"account\":\"") || !p.Text(name)) return false;
    if (name == ACCOUNTS[0]) o.account=0;
    else if (name == ACCOUNTS[1]) o.account=1;
    else return false;
    if (!p.Take(",\"command\":{\"client_order_id\":\"") || !p.Text(oid) || !Token(oid) ||
        !p.Take(",\"op\":\"")) return false;
    o.oid=oid;
    if (p.Take("place\"")) {
        if (p.Take(",\"post_only\":")) {
            if (p.Take("true")) o.post=true;
            else if (!p.Take("false")) return false;
        }
        if (!p.Take(",\"price\":") || !p.Int(o.limit) || !o.limit || o.limit>PRICE_CEILING ||
            !p.Take(",\"qty\":") || !p.Int(o.qty) || !o.qty || o.qty>LOT_CEILING ||
            !p.Take(",\"side\":\"")) return false;
        if (p.Take("buy\"")) o.buy=true;
        else if (!p.Take("sell\"")) return false;
        if (!p.Take(",\"symbol\":\"G/BTC\"")) return false;
        if (p.Take(",\"tif\":\"")) {
            if (p.Take("IOC\"")) o.tif=Time::IOC;
            else if (p.Take("FOK\"")) o.tif=Time::FOK;
            else if (!p.Take("GTC\"")) return false;
        }
        if (o.post && o.tif!=Time::GTC) return false;
    } else if (p.Take("cancel\"")) {
        o.stop=true;
        if (!p.Take(",\"symbol\":\"G/BTC\"")) return false;
    } else return false;

    U expires{0};
    if (!p.Take("},\"domain\":\"") || !p.Take(domain) || !p.Take("\",\"expires\":") ||
        !p.Int(expires) || expires>0x7fffffff || expires<static_cast<U>(height) ||
        !p.Take(",\"nonce\":") || !p.Int(o.nonce) || !o.nonce) return false;
    string_view unsigned_prefix{raw.substr(0,raw.size()-p.rest.size())};
    if (!p.Take(",\"sig\":\"") || !p.Text(sig) || !p.Take(",\"v\":1}") || !p.rest.empty()) return false;
    return VerifySignature(o.account,sig,unsigned_prefix);
}

struct Balance { U base{9}, quote{999}, rb{}, rq{}, pb{}, pq{}; };
struct Order {
    int account{};
    bool buy{};
    std::string oid;
    U price{}, remaining{}, filled{};
    Status status{Status::OPEN};
};
struct Fill { size_t maker{}, taker{}; U price{}, qty{}; };

class Replay {
    std::array<U,2> m_nonces{};
    std::array<Balance,2> m_balances{};
    std::vector<Order> m_orders;
    std::vector<Fill> m_fills;
    size_t m_this_block{0};
    size_t m_total{0};

    std::vector<size_t> Makers(const Intent& taker) const
    {
        std::vector<size_t> v;
        for (size_t j{0};j<m_orders.size();++j) {
            const auto& m{m_orders[j]};
            if (m.status==Status::OPEN && m.buy!=taker.buy &&
                (taker.buy ? m.price<=taker.limit : m.price>=taker.limit)) v.push_back(j);
        }
        std::stable_sort(v.begin(),v.end(),[&](size_t a,size_t b){
            return taker.buy ? m_orders[a].price<m_orders[b].price : m_orders[a].price>m_orders[b].price;
        });
        return v;
    }
    void Cancel(Order& o)
    {
        Balance& f{m_balances[o.account]};
        if (o.buy) {f.rq-=o.price*o.remaining;f.quote+=o.price*o.remaining;}
        else {f.rb-=o.remaining;f.base+=o.remaining;}
        o.status=Status::CANCELED;
    }
    void Match(size_t mi,size_t ti)
    {
        auto& m{m_orders[mi]};
        auto& t{m_orders[ti]};
        const U lots{std::min(m.remaining,t.remaining)}, px{m.price};
        auto& buyer{m.buy ? m : t};
        auto& b{m_balances[buyer.account]};
        auto& s{m_balances[m.buy ? t.account : m.account]};
        b.rq-=buyer.price*lots;
        b.quote+=(buyer.price-px)*lots;
        s.rb-=lots;
        b.pb+=lots;
        s.pq+=px*lots;
        for (auto* o:{&m,&t}) {
            o->remaining-=lots; o->filled+=lots;
            if (!o->remaining) o->status=Status::FILLED;
        }
        m_fills.push_back({mi,ti,px,lots});
    }
    void Execute(const Intent& in)
    {
        for (auto& o:m_orders) {
            if (o.account==in.account && o.oid==in.oid) {
                if (in.stop && o.status==Status::OPEN) Cancel(o);
                return; // duplicate or conflict never executes again in this subset
            }
        }
        if (in.stop) return;
        auto candidates{Makers(in)};
        if (in.post && !candidates.empty()) return;
        if (in.tif==Time::FOK) {
            U capacity{0};
            for (auto j:candidates) {
                if (m_orders[j].account==in.account) break;
                capacity+=m_orders[j].remaining;
            }
            if (capacity<in.qty) return;
        }
        auto& b{m_balances[in.account]};
        if ((in.buy && b.quote<in.limit*in.qty) || (!in.buy && b.base<in.qty)) return;
        if (in.buy) {b.quote-=in.limit*in.qty; b.rq+=in.limit*in.qty;}
        else {b.base-=in.qty;b.rb+=in.qty;}
        m_orders.push_back({in.account,in.buy,in.oid,in.limit,in.qty,0,Status::OPEN});
        size_t taker{m_orders.size()-1};
        for (size_t i:candidates) {
            if (!m_orders[taker].remaining) break;
            if (m_orders[i].account==in.account) {
                Cancel(m_orders[taker]); break;
            }
            Match(i,taker);
        }
        if (in.tif!=Time::GTC && m_orders[taker].status==Status::OPEN) Cancel(m_orders[taker]);
    }
    bool Conserves() const
    {
        U bases{0}, quote{0};
        std::array<U,2> rb{}, rq{};
        for (const auto& o:m_orders) if (o.status==Status::OPEN) {
            if (o.buy) rq[o.account]+=o.price*o.remaining;
            else rb[o.account]+=o.remaining;
        }
        for (size_t j{0};j<2;++j) {
            const auto& b{m_balances[j]};
            if (b.rb!=rb[j] || b.rq!=rq[j]) return false;
            bases+=b.base+b.rb+b.pb;
            quote+=b.quote+b.rq+b.pq;
        }
        return bases==18 && quote==1998;
    }

public:
    void NewBlock() { m_this_block=0; }
    bool Add(string_view raw,string_view domain,int height)
    {
        if (m_this_block>=MAX_BLOCK || m_total>=MAX_ALL) return false;
        Intent in;
        if (!Decode(raw,domain,height,in) || in.nonce!=m_nonces[in.account]+1) return false;
        ++m_this_block; ++m_total; ++m_nonces[in.account];
        Execute(in);
        return Conserves();
    }
    std::string Root(string_view domain) const
    {
        std::string state{domain};
        auto field{[&](U n){state+=':';state+=std::to_string(n);}};
        for(size_t j{0};j<2;++j) {
            state+="\na";field(j);field(m_nonces[j]);
            const auto& b{m_balances[j]};
            for(U x:{b.base,b.quote,b.rb,b.rq,b.pb,b.pq})field(x);
        }
        for(const auto& o:m_orders) {
            state+="\no";field(o.account);field(o.buy);
            field(o.oid.size());state+=':';state+=o.oid;
            field(o.price);field(o.remaining);field(o.filled);field(static_cast<U>(o.status));
        }
        for(const auto& f:m_fills) {
            state+="\nf";field(f.maker);field(f.taker);field(f.price);field(f.qty);
        }
        return Digest("QWEN/SPOT/NATIVE-FIXTURE/STATE/V1", state);
    }
};

} // namespace Consensus::AstraMatch
#endif // BITCOIN_CONSENSUS_ASTRA_SPOT_MATCH_H
