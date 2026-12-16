#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define INITGUID
#include "native_wfp.h"
#include "filter_plan.h"
#include <fwpmu.h>
#include <algorithm>
#include <mutex>
#include "win32_error.h"

namespace {
// Separate from the legacy callout driver's sublayer. No persistent objects or machine-wide permits.
const GUID Sublayer = {0x82b1966d,0xd06a,0x4753,{0xbf,0x1f,0x50,0x3c,0xd8,0x4a,0x8e,0xf2}};
struct Layer { const GUID *key; unsigned direction; bool v6; };
const Layer Layers[] = {
    {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, rules::Outbound, false}, {&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, rules::Inbound, false},
    {&FWPM_LAYER_ALE_AUTH_CONNECT_V6, rules::Outbound, true}, {&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, rules::Inbound, true}
};
using Ids = std::vector<UINT64>;
void Check(DWORD result, const char *operation) {
    if (result != ERROR_SUCCESS) throw win32_error(operation, result);
}
class Transaction {
public:
    explicit Transaction(HANDLE engine) : handle(engine) { Check(FwpmTransactionBegin0(handle, 0), "FwpmTransactionBegin0"); }
    ~Transaction() { if (handle) FwpmTransactionAbort0(handle); }
    void commit() { Check(FwpmTransactionCommit0(handle), "FwpmTransactionCommit0"); handle = nullptr; }
private:
    HANDLE handle;
};
void Remove(HANDLE engine, const Ids &ids) {
    for (auto id : ids) Check(FwpmFilterDeleteById0(engine, id), "FwpmFilterDeleteById0");
}
void Add(HANDLE engine, const Layer &layer, bool permit, FWPM_FILTER_CONDITION0 *conditions, UINT32 count, Ids &ids) {
    FWPM_FILTER0 filter{};
    filter.displayData.name = const_cast<wchar_t*>(permit ? L"PeerBlock exception" : L"PeerBlock IP block");
    if (!permit) filter.flags = FWPM_FILTER_FLAG_INDEXED;
    filter.layerKey = *layer.key;
    filter.subLayerKey = Sublayer;
    filter.weight.type = FWP_UINT64;
    UINT64 weight = permit ? 2 : 1;
    filter.weight.uint64 = &weight;
    // A soft permit skips our lower-weight block in this sublayer; other providers can still block.
    filter.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    filter.numFilterConditions = count;
    filter.filterCondition = conditions;
    UINT64 id;
    Check(FwpmFilterAdd0(engine, &filter, nullptr, &id), "FwpmFilterAdd0");
    ids.push_back(id);
}
enum class AddressForm { IPv4, Mapped, SixToFour };
struct AddressCondition {
    FWP_RANGE0 range{};
    FWP_BYTE_ARRAY16 low{}, high{};
    FWP_V4_ADDR_AND_MASK mask{};
    FWPM_FILTER_CONDITION0 make(rules::Span ip, AddressForm form) {
        FWPM_FILTER_CONDITION0 condition{};
        condition.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        auto &v = condition.conditionValue;
        const bool v6 = form != AddressForm::IPv4;
        if (!v6 && ip.first == ip.last) {
            condition.matchType = FWP_MATCH_EQUAL;
            v.type = FWP_UINT32;
            v.uint32 = ip.first;
        } else if (!v6 && ((ip.first ^ ip.last) & ((ip.first ^ ip.last) + 1u)) == 0 &&
                   (ip.first & (ip.first ^ ip.last)) == 0) {
            condition.matchType = FWP_MATCH_EQUAL;
            mask = {ip.first, ~(ip.first ^ ip.last)};
            v.type = FWP_V4_ADDR_MASK;
            v.v4AddrMask = &mask;
        } else {
            condition.matchType = FWP_MATCH_RANGE;
            v.type = FWP_RANGE_TYPE;
            v.rangeValue = &range;
            if (v6) {
                size_t offset;
                if (form == AddressForm::SixToFour) {
                    low.byteArray16[0] = high.byteArray16[0] = 0x20;
                    low.byteArray16[1] = high.byteArray16[1] = 0x02;
                    offset = 2;
                    memset(high.byteArray16 + 6, 0xff, 10);
                } else {
                    low.byteArray16[10] = high.byteArray16[10] = 0xff;
                    low.byteArray16[11] = high.byteArray16[11] = 0xff;
                    offset = 12;
                }
                auto first = htonl(ip.first), last = htonl(ip.last);
                memcpy(low.byteArray16 + offset, &first, 4);
                memcpy(high.byteArray16 + offset, &last, 4);
                range.valueLow.type = range.valueHigh.type = FWP_BYTE_ARRAY16_TYPE;
                range.valueLow.byteArray16 = &low;
                range.valueHigh.byteArray16 = &high;
            } else {
                range.valueLow.type = range.valueHigh.type = FWP_UINT32;
                range.valueLow.uint32 = ip.first;
                range.valueHigh.uint32 = ip.last;
            }
        }
        return condition;
    }
};
// Cover dual-stack sockets using IPv4-mapped addresses as well as 6to4 hosts.
void AddAddress(HANDLE engine, const Layer &layer, rules::Span ip, FWP_BYTE_BLOB *application, Ids &ids) {
    FWPM_FILTER_CONDITION0 c[2]{};
    if (application) {
        c[1].fieldKey = FWPM_CONDITION_ALE_APP_ID;
        c[1].matchType = FWP_MATCH_EQUAL;
        c[1].conditionValue.type = FWP_BYTE_BLOB_TYPE;
        c[1].conditionValue.byteBlob = application;
    }
    auto install = [&](AddressForm form) {
        AddressCondition storage;
        c[0] = storage.make(ip, form);
        Add(engine, layer, application != nullptr, c, application ? 2 : 1, ids);
    };
    if (layer.v6) {
        install(AddressForm::Mapped);
        install(AddressForm::SixToFour);
    } else install(AddressForm::IPv4);
}
struct Installed {
    rules::Plan plan;
    Ids handles; // Three consecutive filter IDs per segment, in plan order.
};
Installed Reconcile(HANDLE engine, const Installed &old, rules::Plan next, FWP_BYTE_BLOB *app = nullptr) {
    Installed result;
    result.plan = std::move(next);
    result.handles.reserve(3 * result.plan.size());
    rules::ComparePlans(old.plan, result.plan, [&](size_t i) {
        for (size_t n = 3*i; n < 3*i+3; ++n)
            Check(FwpmFilterDeleteById0(engine, old.handles[n]), "FwpmFilterDeleteById0");
    }, [&](const rules::Segment &segment) {
        for (const auto &layer : Layers)
            if (layer.direction == segment.direction)
                AddAddress(engine, layer, segment.ip, app, result.handles);
    }, [&](size_t i) {
        auto first = old.handles.begin()+3*i;
        result.handles.insert(result.handles.end(), first, first+3);
    });
    return result;
}
struct Installed6 {
    rules::Plan6 plan;
    Ids handles;
};
Installed6 Reconcile6(HANDLE engine,const Installed6 &old,rules::Plan6 next,FWP_BYTE_BLOB *app=nullptr) {
    Installed6 result;
    result.plan=std::move(next);
    result.handles.reserve(result.plan.size());
    rules::ComparePlans(old.plan,result.plan,[&](size_t i) {
        Check(FwpmFilterDeleteById0(engine,old.handles[i]),"FwpmFilterDeleteById0");
    },[&](const rules::Segment6 &segment) {
        FWPM_FILTER_CONDITION0 c[2]{};
        FWP_BYTE_ARRAY16 low{},high{};
        std::copy(segment.ip.first.begin(),segment.ip.first.end(),low.byteArray16);
        std::copy(segment.ip.last.begin(),segment.ip.last.end(),high.byteArray16);
        FWP_RANGE0 range{};
        range.valueLow.type=range.valueHigh.type=FWP_BYTE_ARRAY16_TYPE;
        range.valueLow.byteArray16=&low;
        range.valueHigh.byteArray16=&high;
        c[0].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;
        c[0].matchType=FWP_MATCH_RANGE;
        c[0].conditionValue.type=FWP_RANGE_TYPE;
        c[0].conditionValue.rangeValue=&range;
        if (app) {
            c[1].fieldKey=FWPM_CONDITION_ALE_APP_ID;
            c[1].matchType=FWP_MATCH_EQUAL;
            c[1].conditionValue.type=FWP_BYTE_BLOB_TYPE;
            c[1].conditionValue.byteBlob=app;
        }
        for (const auto &layer : Layers)
            if (layer.v6 && layer.direction==segment.direction)
                Add(engine,layer,app!=nullptr,c,app ? 2 : 1,result.handles);
    },[&](size_t i){result.handles.push_back(old.handles[i]);});
    return result;
}

Ids Sorted(const Installed &blocks,const Installed6 &blocks6) {
    auto ids = blocks.handles;
    ids.insert(ids.end(),blocks6.handles.begin(),blocks6.handles.end());
    if (!std::is_sorted(ids.begin(), ids.end())) std::sort(ids.begin(), ids.end());
    return ids;
}
ULONGLONG Ticks(const FILETIME &stamp) {
    return (ULONGLONG(stamp.dwHighDateTime) << 32) | stamp.dwLowDateTime;
}
Ids Ports(HANDLE engine, const std::set<USHORT> &ports, const GUID &field) {
    Ids ids;
    FWPM_FILTER_CONDITION0 c[2]{};
    c[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    c[0].matchType = FWP_MATCH_EQUAL;
    c[0].conditionValue.type = FWP_UINT8;
    c[0].conditionValue.uint8 = IPPROTO_TCP;
    c[1].fieldKey = field;
    for (auto it = ports.begin(); it != ports.end();) {
        USHORT first = *it++, last = first;
        while (it != ports.end() && *it == unsigned(last) + 1) last = *it++;
        FWP_RANGE0 range{};
        if (first == last) {
            c[1].matchType = FWP_MATCH_EQUAL;
            c[1].conditionValue.type = FWP_UINT16;
            c[1].conditionValue.uint16 = first;
        } else {
            range.valueLow.type = range.valueHigh.type = FWP_UINT16;
            range.valueLow.uint16 = first;
            range.valueHigh.uint16 = last;
            c[1].matchType = FWP_MATCH_RANGE;
            c[1].conditionValue.type = FWP_RANGE_TYPE;
            c[1].conditionValue.rangeValue = &range;
        }
        for (const auto &layer : Layers) Add(engine, layer, true, c, 2, ids);
    }
    return ids;
}
}

struct NativeWfp::Impl {
    HANDLE engine = nullptr, subscription = nullptr, stop = nullptr;
    FWP_BYTE_BLOB *appId = nullptr;
    UINT16 layerIds[4]{};
    // Serialize BFE mutations separately. Readers can continue to use the
    // old immutable generation while an update is being prepared.
    std::mutex transactions, state, delivery;
    std::weak_ptr<const rules::Index> lastIndex;
    std::shared_ptr<const rules::Trace> lastTrace;
    std::wstring lastLabel;
    size_t probe = 0;
    action_function callback;
    bool enabled = false, eventLogging = false;
    struct Generation { std::shared_ptr<const rules::Index> index; Ids ids; };
    Generation active, retired;
    std::set<USHORT> localPorts, remotePorts;
    Installed blocks, updater;
    Installed6 blocks6, updater6;
    rules::Plan6 updateAddresses6;
    rules::Plan updateAddresses;
    FILETIME published{};
    Ids localIds, remoteIds, pauseIds;
    bool hasInstalledPolicy() const { return enabled || !pauseIds.empty(); }

    void open() {
        stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stop) throw win32_error("CreateEventW");
        FWPM_SESSION0 session{};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData.name = const_cast<wchar_t*>(L"PeerBlock");
        Check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine), "FwpmEngineOpen0");
        FWPM_SUBLAYER0 sub{};
        sub.subLayerKey = Sublayer;
        sub.displayData.name = const_cast<wchar_t*>(L"PeerBlock");
        sub.weight = 0xe100;
        Check(FwpmSubLayerAdd0(engine, &sub, nullptr), "FwpmSubLayerAdd0");
        wchar_t exe[32768];
        DWORD n = GetModuleFileNameW(nullptr, exe, ARRAYSIZE(exe));
        if (!n || n >= ARRAYSIZE(exe)) throw win32_error("GetModuleFileNameW");
        Check(FwpmGetAppIdFromFileName0(exe, &appId), "FwpmGetAppIdFromFileName0");
        for (size_t i = 0; i < ARRAYSIZE(Layers); ++i) {
            FWPM_LAYER0 *layer = nullptr;
            Check(FwpmLayerGetByKey0(engine, Layers[i].key, &layer), "FwpmLayerGetByKey0");
            layerIds[i] = layer->layerId;
            FwpmFreeMemory0(reinterpret_cast<void**>(&layer));
        }
        FWP_VALUE0 *option = nullptr;
        if (FwpmEngineGetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &option) == ERROR_SUCCESS) {
            const bool collecting = option->type == FWP_UINT32 && option->uint32 != 0;
            FwpmFreeMemory0(reinterpret_cast<void**>(&option));
            if (collecting) {
                FWPM_NET_EVENT_SUBSCRIPTION0 subEvents{};
                eventLogging = FwpmNetEventSubscribe1(engine, &subEvents, notify, this, &subscription) == ERROR_SUCCESS;
            }
        }
    }
    ~Impl() {
        if (stop) SetEvent(stop);
        if (subscription) FwpmNetEventUnsubscribe0(engine, subscription);
        if (engine) FwpmEngineClose0(engine);
        if (appId) FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
        if (stop) CloseHandle(stop);
    }
    static void CALLBACK notify(void *ctx, const FWPM_NET_EVENT2 *event) noexcept {
        // RPC callbacks must not unwind into Windows or issue WFP management calls.
        try { static_cast<Impl*>(ctx)->onEvent(*event); } catch (...) {}
    }
    void onEvent(const FWPM_NET_EVENT2 &event) {
        const auto &h = event.header;
        const bool drop = event.type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP && event.classifyDrop;
        const bool allow = event.type == FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW && event.classifyAllow;
        if ((!drop && !allow) || !(h.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) ||
            !(h.flags & FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET)) return;
        const UINT16 layerId = drop ? event.classifyDrop->layerId : event.classifyAllow->layerId;
        size_t i = 0;
        while (i < ARRAYSIZE(Layers) && layerIds[i] != layerId) ++i;
        if (i == ARRAYSIZE(Layers)) return;
        const auto &layer = Layers[i];
        const bool v6 = h.ipVersion == FWP_IP_VERSION_V6;
        if (v6 != layer.v6 || (!v6 && h.ipVersion != FWP_IP_VERSION_V4)) return;
        std::shared_ptr<const rules::Index> index;
        {
            std::lock_guard<std::mutex> guard(state);
            if (drop) {
                auto id = event.classifyDrop->filterId;
                const bool earlier = Ticks(h.timeStamp) && Ticks(h.timeStamp) < Ticks(published);
                for (auto *gen : {earlier ? &retired : &active, earlier ? &active : &retired})
                    if (std::binary_search(gen->ids.begin(), gen->ids.end(), id)) { index = gen->index; break; }
                if (!index) return; // Never attribute another firewall's block to PeerBlock.
            } else if (!enabled) return;
        }
        action result{};
        auto &remote = layer.direction == rules::Inbound ? result.src : result.dest;
        auto &local = layer.direction == rules::Inbound ? result.dest : result.src;
        const USHORT lp = (h.flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET) ? htons(h.localPort) : 0;
        const USHORT rp = (h.flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) ? htons(h.remotePort) : 0;
        unsigned ip = 0;
        if (v6) {
            local.addr6.sin6_family = remote.addr6.sin6_family = AF_INET6;
            local.addr6.sin6_port = lp;
            remote.addr6.sin6_port = rp;
            memcpy(&local.addr6.sin6_addr, h.localAddrV6.byteArray16, 16);
            memcpy(&remote.addr6.sin6_addr, h.remoteAddrV6.byteArray16, 16);
            if (IN6_IS_ADDR_V4MAPPED(&remote.addr6.sin6_addr)) {
                UINT32 networkIp;
                memcpy(&networkIp, h.remoteAddrV6.byteArray16 + 12, 4);
                ip = ntohl(networkIp);
                if (IN6_IS_ADDR_V4MAPPED(&local.addr6.sin6_addr)) {
                    local.addr4.sin_family = remote.addr4.sin_family = AF_INET;
                    memcpy(&local.addr4.sin_addr, h.localAddrV6.byteArray16 + 12, 4);
                    remote.addr4.sin_addr.s_addr = networkIp;
                }
            } else if (!PbTunnelIPv4(h.remoteAddrV6.byteArray16, &ip)) {
                // The legacy context menu takes a 32-bit IP. Never pass a truncated
                // IPv6 address to it. Native IPv6 attribution is read from the same
                // immutable generation as the WFP event.
                result.hasRemote = false;
                if (drop) {
                    rules::IP6 key;
                    std::copy_n(h.remoteAddrV6.byteArray16,16,key.begin());
                    for (auto id : index->Contributors6(key,layer.direction)) {
                        const auto &e=index->entries6[id];
                        if (!result.label.empty()) result.label+=L"; ";
                        result.label+=index->sources[e.source].name;
                        if (!index->labels[e.label].empty()) result.label+=L" / "+index->labels[e.label];
                    }
                }
            }
        } else {
            ip = h.remoteAddrV4;
            local.addr4.sin_family = remote.addr4.sin_family = AF_INET;
            local.addr4.sin_port = lp;
            remote.addr4.sin_port = rp;
            local.addr4.sin_addr.s_addr = htonl(h.localAddrV4);
            remote.addr4.sin_addr.s_addr = htonl(ip);
        }
        result.protocol = (h.flags & FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) ? h.ipProtocol : 0;
        result.type = drop ? action::blocked : action::allowed;
        result.remoteIp = ip;
        std::lock_guard<std::mutex> guard(delivery);
        if (!callback || WaitForSingleObject(stop, 0) != WAIT_TIMEOUT) return;
        if (drop && result.hasRemote) {
            if (lastTrace && lastTrace->ip == ip && lastTrace->direction == layer.direction &&
                lastIndex.lock() == index) {
                result.trace = lastTrace;
                result.label = lastLabel;
            } else {
                result.trace = std::make_shared<rules::Trace>(index->Explain(ip, layer.direction));
                for (const auto &hit : result.trace->hits) {
                    if (!result.label.empty()) result.label += L"; ";
                    result.label += hit.source;
                    if (!hit.label.empty()) result.label += L" / " + hit.label;
                }
                lastLabel = result.label;
                lastIndex = index;
                lastTrace = result.trace;
            }
        }
        callback(result);
    }
};

NativeWfp::NativeWfp() : impl(new Impl) { impl->open(); }
NativeWfp::~NativeWfp() = default;
HANDLE NativeWfp::stop_event() const { return impl->stop; }
bool NativeWfp::collectsEvents() const { return impl->eventLogging; }
DWORD NativeWfp::health() const {
    // A list transaction is already using the BFE session. Probe on the next timer tick.
    std::unique_lock<std::mutex> lock(impl->transactions, std::try_to_lock);
    if (!lock.owns_lock()) return ERROR_SUCCESS;
    FWPM_SUBLAYER0 *layer = nullptr;
    DWORD result = FwpmSubLayerGetByKey0(impl->engine, &Sublayer, &layer);
    if (layer) FwpmFreeMemory0(reinterpret_cast<void**>(&layer));
    // A bounded sample checks the installed filters as well as the session.
    // Cycle through blocks, port exceptions and pause rules without enumerating BFE.
    for (const auto *ids : {&impl->active.ids, &impl->pauseIds, &impl->remoteIds, &impl->localIds, &impl->updater.handles, &impl->updater6.handles}) {
        if (result != ERROR_SUCCESS || ids->empty()) continue;
        FWPM_FILTER0 *rule = nullptr;
        result = FwpmFilterGetById0(impl->engine, (*ids)[impl->probe % ids->size()], &rule);
        if (rule) {
            if (!IsEqualGUID(rule->subLayerKey, Sublayer) ||
                rule->action.type != (ids == &impl->active.ids ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT))
                result = ERROR_INVALID_DATA;
            FwpmFreeMemory0(reinterpret_cast<void**>(&rule));
        }
    }
    ++impl->probe;
    return result;
}
std::shared_ptr<const rules::Index> NativeWfp::currentPolicy() const {
    std::lock_guard<std::mutex> guard(impl->state);
    return impl->active.index;
}
std::uint64_t NativeWfp::blockcount() const {
    auto index = currentPolicy();
    return index ? index->addressCount : 0;
}
bool NativeWfp::setpolicy(std::shared_ptr<const rules::Index> index) {
    auto plan = rules::MakePlan(index.get());
    auto plan6 = index ? index->policy6 : rules::Plan6{};
    std::lock_guard<std::mutex> serialize(impl->transactions);
    if (impl->active.index == index) return false;
    const bool installed = impl->hasInstalledPolicy();
    const bool changed = installed && (impl->blocks.plan != plan || impl->blocks6.plan != plan6);
    Impl::Generation previous;
    auto publish = [&](Ids ids) {
        GetSystemTimePreciseAsFileTime(&impl->published);
        previous = std::move(impl->retired);
        impl->retired = std::move(impl->active);
        impl->active.ids = std::move(ids);
        impl->active.index = std::move(index);
    };
    if (changed) {
        Transaction tx(impl->engine);
        auto next = Reconcile(impl->engine, impl->blocks, std::move(plan));
        auto next6=Reconcile6(impl->engine,impl->blocks6,std::move(plan6));
        auto ids = Sorted(next,next6);
        {
            std::lock_guard<std::mutex> guard(impl->state);
            tx.commit();
            std::swap(impl->blocks, next);
            std::swap(impl->blocks6,next6);
            publish(std::move(ids));
        }
    } else {
        Ids ids = impl->active.ids;
        std::lock_guard<std::mutex> guard(impl->state);
        publish(std::move(ids));
    }
    return changed;
}
void NativeWfp::setblock(bool enable) {
    std::lock_guard<std::mutex> serialize(impl->transactions);
    std::lock_guard<std::mutex> guard(impl->state);
    if (impl->enabled == enable) return;
    Transaction tx(impl->engine);
    if (!enable) {
        // A soft permit ends classification only in our private sublayer. Four filters
        // can pause a large policy atomically without granting access past another firewall.
        Ids pause;
        for (const auto &layer : Layers) Add(impl->engine, layer, true, nullptr, 0, pause);
        tx.commit();
        impl->pauseIds.swap(pause);
    } else if (!impl->pauseIds.empty()) {
        Remove(impl->engine, impl->pauseIds);
        tx.commit();
        impl->pauseIds.clear();
    } else {
        auto local = Ports(impl->engine, impl->localPorts, FWPM_CONDITION_IP_LOCAL_PORT);
        auto remote = Ports(impl->engine, impl->remotePorts, FWPM_CONDITION_IP_REMOTE_PORT);
        auto update = Reconcile(impl->engine, {}, impl->updateAddresses, impl->appId);
        auto blocks = Reconcile(impl->engine, {}, rules::MakePlan(impl->active.index.get()));
        auto blocks6=Reconcile6(impl->engine,{},impl->active.index ? impl->active.index->policy6 : rules::Plan6{});
        auto update6=Reconcile6(impl->engine,{},impl->updateAddresses6,impl->appId);
        auto ids = Sorted(blocks,blocks6);
        tx.commit();
        impl->active.ids.swap(ids);
        impl->blocks = std::move(blocks);
        impl->blocks6=std::move(blocks6);
        impl->updater6=std::move(update6);
        impl->localIds.swap(local);
        impl->remoteIds.swap(remote);
        impl->updater = std::move(update);
    }
    impl->enabled = enable;
}
void NativeWfp::setports(std::set<USHORT> local, std::set<USHORT> remote) {
    std::lock_guard<std::mutex> guard(impl->transactions);
    const bool localChanged = local != impl->localPorts, remoteChanged = remote != impl->remotePorts;
    if (!localChanged && !remoteChanged) return;
    if (impl->hasInstalledPolicy()) {
        Transaction tx(impl->engine);
        Ids localIds, remoteIds;
        if (localChanged) {
            Remove(impl->engine, impl->localIds);
            localIds = Ports(impl->engine, local, FWPM_CONDITION_IP_LOCAL_PORT);
        }
        if (remoteChanged) {
            Remove(impl->engine, impl->remoteIds);
            remoteIds = Ports(impl->engine, remote, FWPM_CONDITION_IP_REMOTE_PORT);
        }
        tx.commit();
        if (localChanged) impl->localIds.swap(localIds);
        if (remoteChanged) impl->remoteIds.swap(remoteIds);
    }
    impl->localPorts.swap(local);
    impl->remotePorts.swap(remote);
}
void NativeWfp::addUpdateAddress(unsigned ip) {
    std::lock_guard<std::mutex> guard(impl->transactions);
    const rules::Segment segment{{ip,ip},rules::Outbound};
    auto &addresses = impl->updateAddresses;
    auto at = std::lower_bound(addresses.begin(), addresses.end(), segment);
    if (at != addresses.end() && *at == segment) return;
    const auto pos = at-addresses.begin();
    auto &installed = impl->updater;
    const auto grow = [](auto &v, size_t extra) {
        if (v.size() + extra > v.capacity()) v.reserve(2 * (v.size() + extra));
    };
    // Reserve storage before committing. Existing handles stay in their sorted
    // positions relative to the plan, including when a download is redirected.
    grow(addresses, 1);
    if (impl->hasInstalledPolicy()) {
        grow(installed.plan, 1);
        grow(installed.handles, 3);
        Ids ids;
        Transaction tx(impl->engine);
        for (const auto &layer : Layers)
            if (layer.direction == segment.direction)
                AddAddress(impl->engine, layer, segment.ip, impl->appId, ids);
        tx.commit();
        installed.plan.insert(installed.plan.begin()+pos, segment);
        installed.handles.insert(installed.handles.begin()+3*pos, ids.begin(), ids.end());
    }
    addresses.insert(addresses.begin()+pos, segment);
}
void NativeWfp::addUpdateAddress6(const rules::IP6 &ip) {
    std::lock_guard<std::mutex> guard(impl->transactions);
    auto next=impl->updateAddresses6;
    const rules::Segment6 s{{ip,ip},rules::Outbound};
    auto it=std::lower_bound(next.begin(),next.end(),s);
    if (it!=next.end() && *it==s) return;
    next.insert(it,s);
    if (impl->hasInstalledPolicy()) {
        Transaction tx(impl->engine);
        auto installed=Reconcile6(impl->engine,impl->updater6,next,impl->appId);
        tx.commit();
        impl->updater6=std::move(installed);
    }
    impl->updateAddresses6.swap(next);
}
void NativeWfp::setUpdateAddresses(const p2p::list &list) {
    rules::Plan ranges;
    for (const auto &r : list) ranges.push_back({{r.start.ipl, r.end.ipl}, rules::Outbound});
    std::sort(ranges.begin(), ranges.end());
    std::lock_guard<std::mutex> guard(impl->transactions);
    if (impl->updateAddresses == ranges && impl->updateAddresses6.empty()) return;
    if (impl->hasInstalledPolicy()) {
        Transaction tx(impl->engine);
        auto next = Reconcile(impl->engine, impl->updater, ranges, impl->appId);
        Remove(impl->engine,impl->updater6.handles);
        tx.commit();
        impl->updater = std::move(next);
    }
    impl->updateAddresses.swap(ranges);
    impl->updateAddresses6.clear();
    impl->updater6={};
}
void NativeWfp::setactionfunc(const action_function &callback) {
    std::lock_guard<std::mutex> guard(impl->delivery);
    impl->callback = callback;
}
