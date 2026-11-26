// osirus_scan: research, never shipped. Finds the DSP memory words of a Virus
// A/B/C (gearmulator, as the Osirus module runs it) that follow a modulation,
// for Osirus's live_mod (Pung: every synth shows its modulation moving).
// OsTIrus's ti_scan.cpp method, on the A/B/C firmware.
//
//   osirus_scan <roms dir> <out dir> <mode> [byte=value ...]
//   env SCAN_MODEL=A|B|C picks the ROM (default C)
//
// modes:
//   range  the chord held twice, LFO 2 -> Cutoff 1 off then on; every word whose
//          span grows -> range.csv (area,addr,lo0,hi0,lo1,hi1), and those words
//          every 5.8 ms over 3 s with it on -> lfo.csv
//   knob   no modulation, a knob (SCAN_KNOB, default the cutoff, 40) stepped 0..127 while a
//          note is held, SCAN_KREC records of 8 blocks a step (8; 92 is about a second: the
//          Virus smooths a knob slowly): the words given by SCAN_WORDS (X:abc,Y:def) -> knob.csv
//   watch  SCAN_WORDS while SCAN_NOTES start one every SCAN_EVERY blocks -> watch.csv
//   pdis   P memory while a note is held -> p.bin and p.asm (disassembled)
//   hook   the store "mac y0,x0,b a,y:>SCAN_ADDR" at P:SCAN_SITE replaced by a jsr to a stub
//          that logs (value, r0, r1, r4) to a ring at Y:$1E000 -> hook.csv, notes as watch's;
//          SCAN_KNOBSTEP=n steps the cutoff 0..127 every n blocks instead (the calibration)
// Measured this way (src/dsp/virus_livemod.h): A P:$027BD8 -> Y:$2DDC6, B P:$03B8D8 -> Y:$2E972,
// C P:$03B6EB -> Y:$2DB12; r0 the voice; 60 a knob step.
// byte=value: single bytes (page A 0..127, page B 128..255) set before the run.

#include <algorithm>
#include <atomic>
#include <climits>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "virusLib/device.h"
#include "virusLib/dspSingle.h"
#include "virusLib/microcontroller.h"
#include "virusLib/romloader.h"
#include "virusLib/romfile.h"
#include "dsp56kEmu/memory.h"
#include "dsp56kEmu/disasm.h"
#include "dsp56kEmu/dsp.h"
#include "dsp56kEmu/dspthread.h"
#include <thread>
#include <memory>
#include "dsp56kEmu/opcodes.h"

// DspSingle keeps its DSP thread private in this gearmulator: the standard
// explicit-instantiation idiom reads the member without changing the library
template <typename Tag, typename Tag::type M> struct Rob { friend typename Tag::type robbed(Tag) { return M; } };
struct DspThreadTag { typedef std::unique_ptr<dsp56k::DSPThread> virusLib::DspSingle::*type; friend type robbed(DspThreadTag); };
template struct Rob<DspThreadTag, &virusLib::DspSingle::m_dspThread>;
static dsp56k::DSPThread *dspThread(virusLib::DspSingle *d) { return (d->*robbed(DspThreadTag())).get(); }

namespace {
const int BLOCK = 64;
const float RATE = 46875.0f;
virusLib::DspSingle *dsp1 = nullptr, *dsp2 = nullptr;
virusLib::Microcontroller *mc = nullptr;
virusLib::ROMFile *rom = nullptr;
float bl[BLOCK], br[BLOCK];
synthLib::TAudioInputs ins = {};
synthLib::TAudioOutputs outs = {};
std::atomic<uint32_t> cb{0};

void block() { dsp1->processAudio(ins, outs, BLOCK, 0); }
void run(double s) {
    for (int i = 0; i < int(RATE * s / BLOCK); i++) block();
}
void midi(uint8_t a, uint8_t b, uint8_t c) {
    synthLib::SMidiEvent ev(synthLib::MidiEventSource::Host, a, b, c);
    mc->sendMIDI(ev);
}
void param(int idx, int v) {
    std::vector<synthLib::SMidiEvent> resp;
    synthLib::SysexBuffer s = {0xf0, 0x00, 0x20, 0x33, 0x01, 0x10, uint8_t(idx < 128 ? 0x70 : 0x71), 0x40, uint8_t(idx % 128), uint8_t(v & 0x7f), 0xf7};
    mc->sendSysex(s, resp, synthLib::MidiEventSource::Host);
    run(0.01);
}
const dsp56k::Memory &mem() { return dsp1->getMemory(); }
const uint32_t SPAN = getenv("SCAN_SPAN") ? uint32_t(strtoul(getenv("SCAN_SPAN"), nullptr, 16)) : 0x4000;
uint32_t sz(int a) { return std::min(SPAN, mem().size(a ? dsp56k::MemArea_Y : dsp56k::MemArea_X)); }
std::vector<uint32_t> snap() {
    std::vector<uint32_t> s;
    for (int a = 0; a < 2; a++)
        for (uint32_t i = 0; i < sz(a); i++) s.push_back(mem().get(a ? dsp56k::MemArea_Y : dsp56k::MemArea_X, i) & 0xffffff);
    return s;
}
std::vector<std::pair<int, uint32_t>> words() {
    std::vector<std::pair<int, uint32_t>> w;
    const char *e = getenv("SCAN_WORDS");
    if (!e) return w;
    std::string s = e;
    size_t p = 0;
    while (p < s.size()) {
        size_t q = s.find(',', p);
        std::string t = s.substr(p, q == std::string::npos ? std::string::npos : q - p);
        w.push_back({t[0] == 'Y' ? 1 : 0, uint32_t(strtoul(t.c_str() + 2, nullptr, 16))});
        if (q == std::string::npos) break;
        p = q + 1;
    }
    return w;
}
uint32_t wget(const std::pair<int, uint32_t> &w) { return mem().get(w.first ? dsp56k::MemArea_Y : dsp56k::MemArea_X, w.second) & 0xffffff; }
std::vector<uint8_t> notes = {48, 55, 60, 64};
} // namespace

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "osirus_scan <roms> <out> <mode> [byte=value...]\n"); return 2; }
    const std::string out = argv[2], mode = argv[3];
    const char model = getenv("SCAN_MODEL") ? getenv("SCAN_MODEL")[0] : 'C';
    auto roms = virusLib::ROMLoader::findROMs(std::string(argv[1]));
    for (auto &r : roms) {
        virusLib::ROMFile t{r};
        if (t.getModelName()[0] == model) { rom = new virusLib::ROMFile(std::move(r)); break; }
    }
    if (!rom) { fprintf(stderr, "no Virus %c ROM\n", model); return 1; }
    fprintf(stderr, "ROM %s model %s\n", rom->getFilename().c_str(), rom->getModelName().c_str());
    virusLib::Device::createDspInstances(dsp1, dsp2, *rom, RATE);
    mc = new virusLib::Microcontroller(*dsp1, *rom, false);
    dsp1->getAudio().setCallback([&](dsp56k::Audio *) {
        mc->getMidiQueue(0).onAudioWritten();
        if ((cb.fetch_add(1) & 3) == 3) {
            std::vector<synthLib::SMidiEvent> o;
            mc->readMidiOut(o);
            mc->process();
        }
    }, 0);
    virusLib::Device::bootDSPs(dsp1, dsp2, *rom, false);
    outs[0] = bl; outs[1] = br;
    if (rom->getModel() == virusLib::DeviceModel::A) {
        for (int i = 0; i < 32; i++) dsp1->processAudio(ins, outs, 8, 0);
        dsp1->disableESSI1();
    } else {
        for (int i = 0; i < 512 && !mc->dspHasBooted(); i++) dsp1->processAudio(ins, outs, 8, 0);
    }
    mc->sendInitControlCommands(127);
    run(0.05);
    mc->createDefaultState();
    run(0.05);
    mc->sendControlCommand(virusLib::MIDI_CONTROL_HIGH_PAGE, 0x1);
    run(2.0);
    fprintf(stderr, "booted\n");

    // a plain sound, as ti_scan's: no modulation but what a run sets
    if (!getenv("SCAN_BOOTSOUND")) {
        for (int k : {74, 75, 76, 77, 78, 86, 87, 88, 89, 90}) param(k, 64); // LFO amounts: 0
        param(44, 0), param(45, 0);                // filter envelope: no amount
        param(40, 64), param(42, 0), param(51, 0); // cutoff, resonance, filter 1 a low pass
        param(59, 0), param(60, 0), param(61, 127), param(63, 0); // amp env held
        param(67, 50), param(68, 1), param(79, 50), param(80, 1); // LFO 1, 2: triangle about 1 Hz
    }
    for (int i = 4; i < argc; i++) {
        int b = 0, v = 0;
        if (sscanf(argv[i], "%d=%d", &b, &v) == 2) param(b, v);
    }
    run(0.5);
    if (const char *e = getenv("SCAN_NOTES")) {
        notes.clear();
        for (const char *q = e; *q; q++)
            if (q == e || q[-1] == ',') notes.push_back(uint8_t(atoi(q)));
    }

    if (mode == "range") {
        auto span = [&](std::vector<int32_t> &lo, std::vector<int32_t> &hi) {
            for (uint8_t n : notes) midi(0x90, n, 100);
            run(0.4);
            std::vector<uint32_t> s = snap();
            lo.assign(s.size(), INT32_MAX), hi.assign(s.size(), INT32_MIN);
            for (int b = 0; b < int(RATE * 3.0 / BLOCK); b += 4) {
                run(4.0 * BLOCK / RATE);
                s = snap();
                for (size_t i = 0; i < s.size(); i++) {
                    int32_t v = int32_t(s[i] << 8) >> 8;
                    lo[i] = std::min(lo[i], v), hi[i] = std::max(hi[i], v);
                }
            }
            for (uint8_t n : notes) midi(0x80, n, 0);
            run(1.5);
        };
        std::vector<int32_t> lo0, hi0, lo1, hi1;
        span(lo0, hi0);
        int mb = 88, mv = 64 + 50; // LFO 2 -> Cutoff 1
        if (const char *on = getenv("SCAN_MODON")) sscanf(on, "%d=%d", &mb, &mv);
        param(mb, mv);
        span(lo1, hi1);
        FILE *f = fopen((out + "/range.csv").c_str(), "w");
        fprintf(f, "area,addr,lo0,hi0,lo1,hi1\n");
        const uint32_t nx = sz(0);
        std::vector<size_t> cand;
        for (size_t i = 0; i < lo0.size(); i++) {
            int64_t r0 = int64_t(hi0[i]) - lo0[i], r1 = int64_t(hi1[i]) - lo1[i];
            if (r1 > 64 && r1 > 4 * r0) {
                cand.push_back(i);
                fprintf(f, "%c,%x,%d,%d,%d,%d\n", i < nx ? 'X' : 'Y', unsigned(i < nx ? i : i - nx), lo0[i], hi0[i], lo1[i], hi1[i]);
            }
        }
        fclose(f);
        fprintf(stderr, "%zu candidate words\n", cand.size());
        if (cand.size() > 4000) cand.resize(4000);
        FILE *g = fopen((out + "/lfo.csv").c_str(), "w");
        for (size_t c : cand) fprintf(g, "%c:%x,", c < nx ? 'X' : 'Y', unsigned(c < nx ? c : c - nx));
        fprintf(g, "\n");
        for (uint8_t n : notes) midi(0x90, n, 100);
        run(0.4);
        for (int b = 0; b < int(RATE * 3.0 / BLOCK); b += 4) {
            run(4.0 * BLOCK / RATE);
            std::vector<uint32_t> s = snap();
            for (size_t c : cand) fprintf(g, "%u,", s[c]);
            fprintf(g, "\n");
        }
        fclose(g);
        return 0;
    }
    if (mode == "knob" || mode == "watch") {
        auto w = words();
        FILE *f = fopen((out + "/" + mode + ".csv").c_str(), "w");
        fprintf(f, "t,mark");
        for (auto &x : w) fprintf(f, ",%c:%x", x.first ? 'Y' : 'X', unsigned(x.second));
        fprintf(f, "\n");
        int t = 0;
        auto rec = [&](int mark) {
            fprintf(f, "%d,%d", t, mark);
            for (auto &x : w) fprintf(f, ",%u", wget(x));
            fprintf(f, "\n");
        };
        if (mode == "knob") {
            param(getenv("SCAN_KNOB") ? atoi(getenv("SCAN_KNOB")) : 40, 0);
            midi(0x90, 60, 100);
            run(1.5);
            const int kb = getenv("SCAN_KNOB") ? atoi(getenv("SCAN_KNOB")) : 40; // the knob stepped
            for (int k = 0; k <= 127; k++) {
                param(kb, k);
                const int nrec = getenv("SCAN_KREC") ? atoi(getenv("SCAN_KREC")) : 8; // records a knob (8 blocks each)
                for (int i = 0; i < nrec; i++) { run(8.0 * BLOCK / RATE); t++; if (i >= nrec - 4) rec(k); }
            }
            midi(0x80, 60, 0);
        } else {
            const int every = getenv("SCAN_EVERY") ? atoi(getenv("SCAN_EVERY")) : 40;
            const int total = getenv("SCAN_RECS") ? atoi(getenv("SCAN_RECS")) : 400;
            const int offAt = getenv("SCAN_OFF_AT") ? atoi(getenv("SCAN_OFF_AT")) : -1;
            for (int i = 0; i < total; i++) {
                int mark = -1;
                if (i % every == 0 && size_t(i / every) < notes.size()) midi(0x90, notes[size_t(i / every)], 100), mark = notes[size_t(i / every)];
                if (i == offAt) for (uint8_t n : notes) midi(0x80, n, 0), mark = 0;
                run(4.0 * BLOCK / RATE);
                t = i;
                rec(mark);
            }
        }
        fclose(f);
        return 0;
    }
    if (mode == "hook") {
        // SCAN_SITE=hex (the store), SCAN_ADDR=hex (its target): mac y0,x0,b a,y:>ADDR, as the TI's
        const uint32_t site = strtoul(getenv("SCAN_SITE"), nullptr, 16), addr = strtoul(getenv("SCAN_ADDR"), nullptr, 16);
        const uint32_t orig[2] = {0x5e70da, addr};
        std::vector<uint32_t> code = {0x057079, 0x01dff5, 0x0003f8, 0, 0, 0, 0x6f7000, 0x01dff0, 0x057067, 0x01dff1,
            0x6ff000, 0x01dff2, 0x05f427, 0x001fff, 0, 0,
            0x5e5f00, 0x685f00, 0x695f00, 0x6c5f00, // a, r0, r1, r4 -> y:(r7)+
            0x6f7000, 0x01dff2, 0x05f067, 0x01dff1, 0x6ff000, 0x01dff0, 0, 0, 0x05f079, 0x01dff5, 0, 0,
            orig[0], orig[1], 0x00000c};
        {
            static dsp56k::Opcodes ops2;
            dsp56k::Disassembler dis(ops2);
            std::string t;
            dis.disassembleMemoryBlock(t, code, 0x1f000, false, true, true);
            fprintf(stderr, "stub:\n%s", t.c_str());
        }
        dsp56k::DSP &d = dsp1->getDSP();
        std::mutex &mu = dspThread(dsp1)->mutex();
        std::atomic<int> done{0};
        std::thread patcher([&] {
            for (int i = 0; i < 2000000 && !done; i++) {
                if (!mu.try_lock()) { std::this_thread::yield(); continue; }
                const bool known = (mem().get(dsp56k::MemArea_P, site) & 0xffffff) == orig[0] && (mem().get(dsp56k::MemArea_P, site + 1) & 0xffffff) == orig[1];
                const uint32_t pc = d.getPC().toWord();
                if (known && pc != site + 1) {
                    d.memWrite(dsp56k::MemArea_Y, 0x1dff2, 0x1e000);
                    for (uint32_t a = 0x1e000; a < 0x20000; a++) d.memWrite(dsp56k::MemArea_Y, a, 0);
                    for (size_t k = 0; k < code.size(); k++) d.memWriteP(0x1f000 + uint32_t(k), code[k]);
                    d.memWriteP(site + 1, 0x01f000), d.memWriteP(site, 0x0bf080);
                    done = 1;
                } else if (!known) done = -1;
                mu.unlock();
            }
        });
        for (int i = 0; i < 20000 && !done; i++) block();
        patcher.join();
        fprintf(stderr, "hooked: %d\n", int(done));
        if (done != 1) return 4;
        const int every = getenv("SCAN_EVERY") ? atoi(getenv("SCAN_EVERY")) : 100;
        const int total = getenv("SCAN_BLOCKS") ? atoi(getenv("SCAN_BLOCKS")) : 700;
        const int offAt = getenv("SCAN_OFF_AT") ? atoi(getenv("SCAN_OFF_AT")) : -1;
        FILE *f = fopen((out + "/hook.csv").c_str(), "w");
        fprintf(f, "t,mark,value,r0,r1,r4\n");
        uint32_t rd = 0x1e000;
        // SCAN_KNOBSTEP=n: a note held, the cutoff knob stepped 0..127 every n blocks (mark = the knob + 1000)
        const int kstep = getenv("SCAN_KNOBSTEP") ? atoi(getenv("SCAN_KNOBSTEP")) : 0;
        for (int i = 0; i < (kstep ? kstep * 130 : total); i++) {
            int mark = -1;
            if (kstep) {
                if (i == 0) { param(40, 0); midi(0x90, notes[0], 100); run(1.5); } // settled at 0 first
                if (i % kstep == 0 && i / kstep <= 127) param(40, i / kstep), mark = 1000 + i / kstep;
            } else if (i % every == 0 && size_t(i / every) < notes.size()) midi(0x90, notes[size_t(i / every)], 100), mark = notes[size_t(i / every)];
            if (i == offAt) { for (uint8_t n : notes) midi(0x80, n, 0); mark = 0; }
            block();
            const uint32_t wr = mem().get(dsp56k::MemArea_Y, 0x1dff2) & 0xffffff;
            if (wr < 0x1e000 || wr > 0x1ffff || (wr & 3)) continue;
            int guard = 0;
            while (rd != wr && guard++ < 4096) {
                uint32_t v[4];
                for (int k = 0; k < 4; k++) v[k] = mem().get(dsp56k::MemArea_Y, 0x1e000 | ((rd + k) & 0x1fff)) & 0xffffff;
                fprintf(f, "%d,%d,%u,%x,%x,%x\n", i, mark, v[0], v[1], v[2], v[3]);
                mark = -1;
                rd = 0x1e000 | ((rd + 4) & 0x1fff);
            }
        }
        fclose(f);
        return 0;
    }
    if (mode == "pdis") {
        midi(0x90, 60, 100);
        run(0.5);
        const uint32_t n = mem().size(dsp56k::MemArea_P);
        std::vector<uint32_t> p(n);
        for (uint32_t i = 0; i < n; i++) p[i] = mem().get(dsp56k::MemArea_P, i) & 0xffffff;
        FILE *f = fopen((out + "/p.bin").c_str(), "wb");
        fwrite(p.data(), 4, p.size(), f);
        fclose(f);
        fprintf(stderr, "P: %x words\n", n);
        uint32_t last = 0;
        for (uint32_t i = 0; i < n; i++) if (p[i]) last = i;
        p.resize(last + 2);
        static dsp56k::Opcodes ops;
        dsp56k::Disassembler d(ops);
        std::string text;
        d.disassembleMemoryBlock(text, p, 0, true, true, true);
        FILE *g = fopen((out + "/p.asm").c_str(), "w");
        fputs(text.c_str(), g);
        fclose(g);
        return 0;
    }
    return 2;
}
