// MP-SPDZ 0.4.3's offline machine, with its application-byte counter exported.
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include "GC/TinierSecret.h"
#include "Machines/SPDZ.hpp"
#include "Math/gfp.hpp"
#include "Processor/FieldMachine.hpp"
#include "Processor/OfflineMachine.hpp"
#include "Protocols/MascotPrep.hpp"

class CountedNetwork : public DishonestMajorityMachine
{
public:
    using DishonestMajorityMachine::DishonestMajorityMachine;
    Player* network = nullptr;
    string staged_triples_path;
    chrono::steady_clock::time_point last = chrono::steady_clock::now();
    size_t last_sent = 0;
    struct Stage { double ms = 0; size_t bytes = 0; unsigned calls = 0; };
    map<string, Stage> stages;

    void checkpoint(const string& name)
    {
        auto sent = network->total_comm().sent;
        auto now = chrono::steady_clock::now();
        auto& stage = stages[name];
        stage.ms += chrono::duration<double, milli>(now - last).count();
        stage.bytes += sent - last_sent;
        ++stage.calls;
        last = now;
        last_sent = sent;
    }

    Player* new_player(const string& name)
    {
        network = DishonestMajorityMachine::new_player(name);
        return network;
    }
};

using FieldShare = Share<gfp_<0, 2>>;

// Personal triples stay in their own per-player buffers. Their input masks
// are ordinary Tinier inputs for the specified sender. Pull fresh masks
// from the field processor's same-round Tinier prep (same player and MAC)
// instead of constructing another set of OT threads for each sender.
using BinaryShare = FieldShare::bit_type::part_type;
class PersonalInputPrep : public BinaryShare::LivePrep
{
    using Native = BinaryShare::LivePrep;
    Native& inputs;
public:
    PersonalInputPrep(DataPositions& usage, int player, Native& inputs) :
        Native(usage, player), inputs(inputs) {}

    void set_protocol(BinaryShare::Protocol&) override
    {
        // The shared input backend is initialized by the mixed processor.
    }

    void get_input_no_count(BinaryShare& a, BinaryShare::open_type& x, int player) override
    {
        inputs.get_input_no_count(a, x, player);
    }
};

// Keep the native MASCOT checks and observe the actual checked batch size.
class RoundPrep : public FieldShare::LivePrep
{
    using T = FieldShare;
public:
    explicit RoundPrep(DataPositions& usage) :
        BufferPrep<T>(usage), BitPrep<T>(nullptr, usage), RingPrep<T>(nullptr, usage),
        MaliciousDabitOnlyPrep<T>(nullptr, usage), MaliciousRingPrep<T>(nullptr, usage),
        MascotTriplePrep<T>(nullptr, usage), MascotDabitOnlyPrep<T>(nullptr, usage),
        MascotPrep<T>(nullptr, usage), T::LivePrep(nullptr, usage) {}

    const int dabit_limit = getenv("BIO_DABIT_BATCH_LIMIT") ?
        stoi(getenv("BIO_DABIT_BATCH_LIMIT")) : OnlineOptions::singleton.batch_size;
    // The native prime-field daBit sacrifice requests S*(S+ceil(log2(n)))
    // authenticated masks together. Its square generator pulls triples on
    // demand. Bound each OT refill, keeping the full sacrifice and MAC check.
    const int triple_limit = getenv("BIO_TRIPLE_BATCH_LIMIT") ?
        stoi(getenv("BIO_TRIPLE_BATCH_LIMIT")) : 0;
    void buffer_triples() override
    {
        int wanted = BaseMachine::batch_size<T>(DATA_TRIPLE, this->buffer_size);
        if (triple_limit && wanted > triple_limit)
        {
            BufferScope scope(*this, triple_limit);
            MascotTriplePrep<T>::buffer_triples();
        }
        else
            MascotTriplePrep<T>::buffer_triples();
    }

    void get_input_no_count(T& a, T::open_type& x, int player) override
    {
        if (triple_limit && this->buffer_size > triple_limit)
        {
            BufferScope scope(*this, triple_limit);
            BufferPrep<T>::get_input_no_count(a, x, player);
        }
        else
            BufferPrep<T>::get_input_no_count(a, x, player);
    }

    long remaining = 0;
    void take(T& a, T::bit_type& b)
    {
        if (remaining <= 0)
            throw logic_error("unexpected daBit request");
        if (dabits.empty())
        {
            int requested = min<long>(remaining, dabit_limit);
            cout << "BIO_ENTER dabit_refill " << requested << " " << remaining << endl;
            BufferScope scope(*this, requested);
            auto start = chrono::steady_clock::now();
            get_dabit(a, b);
            double ms = chrono::duration<double, milli>(chrono::steady_clock::now() - start).count();
            cout << "BIO_DABIT_BATCH " << requested << " " << dabits.size() + 1
                 << " " << ms << endl;
        }
        else
            get_dabit(a, b);
        --remaining;
    }

    bool limb_refill_needed(int width) { return edabits[{true, width}].empty(); }

    size_t unused() const { return dabits.size(); }
};

// The single-thread biometric VM reads ordinary tuples in BUFFER_SIZE blocks.
// Generate the whole file block together, including its genuine padding. The
// default scheduler sizes daBit batches for circuit consumption (only two),
// whereas the file writer must supply at least one complete block.
template<>
template<>
void OfflineMachine<CountedNetwork>::generate<FieldShare>()
{
    using T = FieldShare;
    cout << "BIO_ENTER field_setup" << endl;
    checkpoint("machine_setup");
    T::clear::next::init<T::clear>(false);
    T::clear::write_setup<T>(P.num_players());
    auto key = T::LivePrep::get_mac_key(P);
    DataPositions generated(P.num_players());
    T::MAC_Check check(key);
    RoundPrep prep(generated);
    SubProcessor<T> processor(check, prep, P);
    if (P.num_players() == 10)
    {
        for (int i = 0; i < P.num_players(); ++i)
        {
            auto& slot = processor.personal_bit_preps.at(i);
            auto replacement = make_unique<PersonalInputPrep>(generated, i, processor.bit_prep);
            delete slot;  // native placeholder has not been used yet
            slot = replacement.release();
        }
    }
    checkpoint("field_setup");
    auto open_file = [](const string& path) {
        ofstream out;
        out.exceptions(ios::badbit | ios::failbit);
        out.open(path, ios::binary);
        file_signature<T>().output(out);
        return out;
    };

    const auto& counts = usage.files[DATA_INT];
    const char* configured = getenv("BIO_WIDE_EDABIT");
    const string mode = configured ? configured : "shared-buffer";
    const bool native = mode == "native";
    const bool shared_buffer = mode == "shared-buffer";
    const bool aligned = shared_buffer || mode == "aligned";
    const bool limbs = aligned || mode == "limbs";
    if (!native && !limbs && mode != "pooled")
        throw invalid_argument("unknown BIO_WIDE_EDABIT mode");
    const int limb_width = aligned ? 31 : 42;
    const int limb_count = 127 / limb_width;
    // For four 31-bit limbs, 256 masks consume exactly one 1024-output
    // sacrifice batch. Build a short tail from fresh checked daBits.
    auto block_masks = [aligned, limbs](int width, int count) {
        if (!limbs || width != 127)
            return 0;
        return aligned ? count / 256 * 256 : count;
    };
    map<int, int> needed;
    for (auto& entry : usage.edabits)
        needed[entry.first.second] += entry.second;
    if (counts[DATA_DABIT])
        prep.remaining = buffered_total(counts[DATA_DABIT], BUFFER_SIZE);
    for (auto [width, n] : needed)
        if (n && !(native && width == 127))
        {
            int count = buffered_total(n, 1);
            prep.remaining += long(width) * count;
            prep.remaining -= long(limb_width * limb_count) * block_masks(width, count);
        }
    cout << "BIO_ENTER field_tuples" << endl;
    for (size_t i = 0; i < counts.size(); ++i)
    {
        if (counts[i] == 0)
            continue;
        auto type = Dtype(i);
        auto out = open_file(Sub_Data_Files<T>::get_filename(playerNames, type, 0));
        if (type == DATA_RANDOM || type == DATA_OPEN)
            continue;  // MP-SPDZ accounts for any required masks via input tuples.
        int count = buffered_total(counts[i], BUFFER_SIZE);
        BufferScope scope(prep, min(count, OnlineOptions::singleton.batch_size));
        if (type == DATA_DABIT)
        {
            for (int j = 0; j < count; ++j)
            {
                T a;
                T::bit_type b;
                prep.take(a, b);
                dabit<T>(a, b).output(out, false);
            }
        }
        else
        {
            vector<T> tuple(DataPositions::tuple_size[i]);
            for (int j = 0; j < count; ++j)
            {
                prep.get(type, tuple.data());
                for (auto& share : tuple)
                    share.output(out, false);
            }
        }
        out.close();
    }

    cout << "BIO_ENTER input_masks" << endl;
    checkpoint("field_tuples");
    for (int i = 0; i < P.num_players(); ++i)
    {
        long needed = usage.inputs[i][DATA_INT] + Sub_Data_Files<T>::additional_inputs(usage);
        if (!needed)
            continue;
        int count = buffered_total(needed, BUFFER_SIZE);
        BufferScope scope(prep, min(count, OnlineOptions::singleton.batch_size));
        auto out = open_file(Sub_Data_Files<T>::get_input_filename(playerNames, i, 0));
        InputTuple<T> tuple;
        for (int j = 0; j < count; ++j)
        {
            prep.get_input(tuple.share, tuple.value, i);
            tuple.share.output(out, false);
            if (i == P.my_num())
                tuple.value.output(out, false);
        }
        out.close();
    }

    checkpoint("input_masks");
    const int base_batch = OnlineOptions::singleton.batch_size;
    // A daBit supplies authenticated arithmetic and binary shares of the
    // same random bit. Independent, checked daBits can be packed into a
    // strict edaBit by a local weighted sum in F_p, with no carry protocol.
    static_assert(edabitvec<T>::MAX_SIZE == 1, "writer requires Tinier bit shares");
    for (auto [width, n] : needed)
    {
        if (!n)
            continue;
        int count = buffered_total(n, 1);
        int composed = block_masks(width, count);
        auto start = chrono::steady_clock::now();
        auto sent = P.total_comm().sent;
        auto out = open_file(Sub_Data_Files<T>::get_edabit_filename(playerNames, width, 0));
        cout << "BIO_ENTER edabit_" << width << endl;
        checkpoint("edabit_setup");
        if (composed && getenv("BIO_LIMB_BATCH"))
            OnlineOptions::singleton.batch_size = stoi(getenv("BIO_LIMB_BATCH"));
        for (int j = 0; j < count; ++j)
        {
            if (native && width == 127)
            {
                auto item = prep.get_edabitvec(true, width);
                checkpoint("native_wide_material");
                item.output(width, out);
                checkpoint("edabit_write");
                continue;
            }
            edabitvec<T> item;
            T whole = {};
            int offset = 0;
            if (j < composed)
            {
                // Each block supplies fresh, authenticated shares in both domains.
                BufferScope scope(prep, min(composed * limb_count, OnlineOptions::singleton.batch_size));
                for (int k = 0; k < limb_count; ++k)
                {
                    bool refill = prep.limb_refill_needed(limb_width);
                    if (refill) cout << "BIO_ENTER limb_refill" << endl;
                    auto limb = prep.get_edabitvec(true, limb_width);
                    checkpoint(refill ? "limb_refill" : "limb_cached");
                    whole += limb.get_a(0) << offset;
                    for (int bit = 0; bit < limb_width; ++bit)
                        item.b.push_back(limb.b[bit]);
                    offset += limb_width;
                    checkpoint("limb_assembly");
                }
            }
            for (int bit = offset; bit < width; ++bit)
            {
                T a;
                T::bit_type b;
                prep.take(a, b);
                whole += a << bit;
                item.b.push_back(T::bit_type::part_type(b));
            }
            item.push_a(whole);
            checkpoint(j < composed ? "limb_completion" : "standalone_bits");
            item.output(width, out);
            checkpoint("edabit_write");
        }
        out.close();
        OnlineOptions::singleton.batch_size = base_batch;
        checkpoint("edabit_write");
        double ms = chrono::duration<double, milli>(chrono::steady_clock::now() - start).count();
        cout << "BIO_EDABIT_FILE " << width << " " << count << " " << ms
             << " " << P.total_comm().sent - sent << endl;
    }
    if (prep.remaining)
        throw logic_error("incomplete daBit allocation");
    cout << "BIO_DABIT_UNUSED " << prep.unused() << endl;
    check.Check(P);
    checkpoint("field_check");
    if (getenv("BIO_BINARY_BATCH"))
        OnlineOptions::singleton.batch_size = stoi(getenv("BIO_BINARY_BATCH"));
    // The remaining domains are generated by MP-SPDZ after this function.
    // Let MP-SPDZ select bucket 4 for large Tinier batches, or 5 for small
    // batches, using its own 40-bit shuffle-sacrifice thresholds.
    if (aligned)
        OnlineOptions::singleton.bucket_size = 4;

    // The mixed-circuit worker already holds fresh, checked Tinier triples.
    // Continue consuming its buffer for this round, under the same MAC key.
    // Leave setup, MAC verification and all other binary files to OfflineMachine.
    using BT = T::bit_type::part_type;
    auto& required = usage.files[BT::clear::field_type()][DATA_TRIPLE];
    if (shared_buffer && required > 0)
    {
        cout << "BIO_ENTER binary_triples" << endl;
        auto& thread = GC::ShareThread<T::bit_type>::s();
        SubProcessor<BT> binary(thread.MC->get_part_MC(), processor.bit_prep, P);
        auto path = Sub_Data_Files<BT>::get_filename(playerNames, DATA_TRIPLE, 0);
        ofstream out;
        out.exceptions(ios::badbit | ios::failbit);
        out.open(path + ".pending", ios::binary);
        file_signature<BT>().output(out);
        int count = buffered_total(required, BUFFER_SIZE);
        for (int i = 0; i < count; ++i)
        {
            auto triple = processor.bit_prep.get_triple(1);
            for (auto& share : triple)
                share.output(out, false);
        }
        out.close();
        // The native pass removes empty file types. Publish the staged file
        // only after that pass and the native final checks have completed.
        required = 0;
        staged_triples_path = path;
        checkpoint("binary_triples");
    }
}

int main(int argc, const char** argv)
{
    ez::ezOptionParser parser;
    auto& options = OnlineOptions::singleton;
    options = {parser, argc, argv, Share<gfp0>(), true, gf2n()};
    cout << "BIO_ENTER machine_setup" << endl;
    OfflineMachine<CountedNetwork> machine(argc, argv, parser, options, gf2n());
    if (options.prime != ((bigint(1) << 127) - 1))
        throw runtime_error("biometric preprocessing requires the configured 127-bit prime");
    machine.run<Share<gfp_<0, 2>>, Share<gf2n>>();
    if (!machine.staged_triples_path.empty())
        std::filesystem::rename(machine.staged_triples_path + ".pending", machine.staged_triples_path);
    machine.checkpoint("native_domains_and_final_checks");
    for (const auto& [name, stage] : machine.stages)
        cout << "BIO_STAGE " << name << " " << stage.calls << " " << stage.ms
             << " " << stage.bytes << endl;
    cout << "BIO_OFFLINE_SENT_BYTES=" << machine.network->total_comm().sent << endl;
}
