// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2012 The Bitcoin developers
// Copyright (c) 2017-2021 The Denarius developers
// Copyright (c) 2019-2026 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <malloc.h>   // Block Index V2: malloc_trim for authoritative arena release (Linux/glibc)
#include <memory>     // A.13.4-R3 bounded CTxDB lifetime
#include <cstdlib>    // -pfprefetch numeric validation
#include <cerrno>     // -pfprefetch numeric validation
#include "init.h"
#include "blockacctrace.h"
#include "blockindex_authoritative_live.h"
#include "main.h"
#include "supply_anchor.h"
#include "chainstate/observe_hook.h"   // S1.7 off-by-default Store3A mirror during -loadblock replay
#include "kernel.h"
#include "miner.h"
#include "chainstate/txloc/txloc.h"
#include "walletdb.h"
#include "innovarpc.h"
#include "net.h"
#include "init.h"
#include "util.h"
#include "ui_interface.h"
#include "checkpoints.h"
#include "ibdefficiency.h"
#include "ibdactivepath.h"
#include "p2pprop.h"
#include "txlat.h"
#include "ibdblocklatency.h"
#include "ibdsemantic.h"
#include "ibdforensic.h"
#include "ibdexptrace.h"
#include "pinglifecycletrace.h"
#include "headersservededup.h"
#include "getblocksservedinvzero.h"
#include "blockindex_shadow_startup.h"
#include "blockindex_authoritative_startup.h"
#include "blockindex_active_chain_reader.h"
#include "blockindex_generation_lifecycle.h"
#include "blockindex_startup_ownership.h"
#include "blockindex_native_bootstrap.h"
#include "hreg_registration.h"
#include "blockindex_residency_counters.h"
#include "activecollateralnode.h"
#include "collateralnodeconfig.h"
#include "innova_spinner_frames.h"
#include "bootstrap.h"
#include "dandelion.h"
#include "candidate_frontier.h"


#include <boost/filesystem.hpp>
#include <boost/filesystem/fstream.hpp>
#include <boost/interprocess/sync/file_lock.hpp>
#include <boost/algorithm/string/predicate.hpp>
#include <boost/lexical_cast.hpp>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <string>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <atomic>
#include <vector>
#include <cstring>

#ifndef WIN32
#include <signal.h>
#include <sys/ioctl.h>
#include <unistd.h>
#endif


using namespace std;
namespace fs = boost::filesystem;

CWallet* pwalletMain = NULL;
CClientUIInterface uiInterface;
bool fConfChange;
bool fEnforceCanonical;
bool fMinimizeCoinAge;
unsigned int nNodeLifespan;
unsigned int nDerivationMethodIndex;
unsigned int nMinerSleep;

unsigned short const onion_port = 9089; //Tor Onion Routing Default Port

unsigned int nBlockMaxSize;
unsigned int nBlockPrioritySize;
unsigned int nBlockMinSize;
int64_t nMinTxFee = MIN_TX_FEE;

bool fUseFastIndex;
enum Checkpoints::CPMode CheckpointsMode;

//////////////////////////////////////////////////////////////////////////////
//
// Shutdown
//

// The first shutdown thread does the cleanup and exits the whole process.
// Keep a startup failure visible even if another thread owns that cleanup.
static std::atomic<int> shutdownExitStatus{EXIT_SUCCESS};

void ExitTimeout(void* parg)
{
#ifdef WIN32
    //MilliSleep(5000);
    sleep(5);
    ExitProcess(shutdownExitStatus.load());
#endif
}

void StartShutdown()
{
#ifdef QT_GUI
    // ensure we leave the Qt main loop for a clean GUI exit (Shutdown() is called in bitcoin.cpp afterwards)
    uiInterface.QueueShutdown();
#else
    // Without UI, Shutdown() can simply be started in a new thread
    NewThread(Shutdown, NULL);
#endif
}

void Shutdown(void* parg)
{
    static CCriticalSection cs_Shutdown;
    static bool fTaken;
    printf("Shutdown is in progress...\n\n");

    // Make this thread recognisable as the shutdown thread
    RenameThread("innova-shutoff");

    bool fFirstThread = false;
    {
        TRY_LOCK(cs_Shutdown, lockShutdown);
        if (lockShutdown)
        {
            fFirstThread = !fTaken;
            fTaken = true;
        }
    }
    static bool fExit;
    if (fFirstThread)
    {
        fShutdown = true;
        ShutdownCPUMining();

        // the shutdown contract (T6, variant A) / single writer: no transition may be queued into
        // a store that is about to be flushed and closed. Pending requests are
        // cancelled (nothing committed); the one in flight finishes here, with its
        // own result, before the durable flushes below run.
        BpmShutdownExecutor();

        // core perf (-tipcommitbatch): DURABILITY ORDER, block index first. The
        // mutable tip IS the authority for the accepted chain, so its residual RAM
        // window is published before anything else; Store3A is committed only when
        // this succeeded (see the gated block below). Without this flush a clean
        // stop left tip.meta at the last batch boundary while legacy/Store3A sat at
        // the real tip, and the next start failed the reconcile.
        bool fIndexDurable = true;
        if (g_fAuthoritativeStartup)
        {
            LOCK(cs_main);
            fIndexDurable = FlushAuthoritativeTipWindowAtShutdown();
            if (!fIndexDurable)
            {
                printf("Shutdown: DURABILITY FAILURE -- authoritative tip window was NOT published; "
                       "the durable tip stays at the last batch boundary\n");
                fflush(stdout);
            }
        }

        // core S5 (F-7): commit a pending Store3A batch before the process leaves. Without this
        // a GRACEFUL stop left the pages of an applied-but-uncommitted batch behind with no
        // MANIFEST, and the next start had to recover from generation 0 (and, before the S5 fix,
        // could not open the datadir at all). cs_main excludes a concurrent ConnectBlock /
        // Disconnect from mutating the batch while it is published. A failure is reported, never
        // hidden: the next start rolls back to the committed generation and replays the chain.
        // DURABILITY ORDER (core perf): the commit is SKIPPED when the block index could not be
        // published -- a Store3A state AHEAD of the block index is unrecoverable at startup
        // (reconcile fails closed), while a store BEHIND the index is safely replayed.
        {
            LOCK(cs_main);
            if (s16::g_chainObserve.store != NULL && s16::g_chainObserve.store->opened() &&
                !s16::g_chainObserve.pending.empty())
            {
                const size_t nPending = s16::g_chainObserve.pending.size();
                if (!fIndexDurable)
                {
                    printf("Shutdown: Store3A pending batch NOT committed (%d block(s)): "
                           "block index durability failed (the store must never run ahead of the "
                           "block index; the next start replays it)\n", (int)nPending);
                }
                else if (s16::g_chainObserve.FlushPending())
                {
                    printf("Shutdown: Store3A pending batch committed (%d block(s))\n", (int)nPending);
                }
                else
                {
                    printf("Shutdown: Store3A pending-batch flush FAILED after %d block(s): %s\n",
                           (int)nPending, s16::g_chainObserve.lastOpError.c_str());
                }
                fflush(stdout);
            }
        }

        if (fHybridSPV && pwalletMain)
        {
            printf("Saving SPV UTXO cache...\n");
            pwalletMain->SaveSPVUtxoCache();
        }

        FCloseBlockFile();
        IBDEfficiencyShutdownSummary();
        ibdblocklatency::Dump();
        ibdforensic::ShutdownAndDump();
        ibdexptrace::EmitSummary(GetTimeMicros());

        Finalise();
        /*

        mempool.AddTransactionsUpdated(1);
//        CTxDB().Close();
        bitdb.Flush(false);
        StopNode();
        bitdb.Flush(true);
        fs::remove(GetPidFile());
        UnregisterWallet(pwalletMain);
        delete pwalletMain;
        */
        NewThread(ExitTimeout, NULL);
        MilliSleep(50);
        printf("Innova exited\n\n");
        fExit = true;
#ifndef QT_GUI
        // ensure non-UI client gets exited here, but let Bitcoin-Qt reach 'return 0;' in bitcoin.cpp
        exit(shutdownExitStatus.load());
#endif
    } else
    {
        while (!fExit)
            MilliSleep(500);
        MilliSleep(100);
        ExitThread(0);
    };
}

void HandleSIGTERM(int)
{
    fRequestShutdown = true;
}

void HandleSIGHUP(int)
{
    fReopenDebugLog = true;
}





//////////////////////////////////////////////////////////////////////////////
//
// Start
//
static bool AppInit2WithOutcome(bool& cleanExit);

#if !defined(QT_GUI)
namespace
{
class CStartupSpinner
{
public:
    CStartupSpinner() : fEnabled(false), fStop(false), nPrintedLines(0)
    {
#ifndef WIN32
        if (fDaemon)
            return;
        if (!isatty(STDERR_FILENO))
            return;
#endif
        fEnabled = true;
        spinnerThread = std::thread(&CStartupSpinner::Run, this);
    }

    ~CStartupSpinner()
    {
        Stop();
    }

private:
    static const int kSpinnerLineCount = INNOVA_SPINNER_LINE_COUNT;

    int GetFrameWidth(int frame) const
    {
        int width = 0;
        for (int i = 0; i < kSpinnerLineCount; ++i)
        {
            int lineWidth = static_cast<int>(strlen(INNOVA_SPINNER_FRAMES[frame][i]));
            if (lineWidth > width)
                width = lineWidth;
        }
        return width;
    }

    void GetTerminalSize(int& rows, int& cols) const
    {
        rows = 0;
        cols = 0;
#ifndef WIN32
        struct winsize ws;
        if (ioctl(STDERR_FILENO, TIOCGWINSZ, &ws) == 0)
        {
            if (ws.ws_row > 0)
                rows = ws.ws_row;
            if (ws.ws_col > 0)
                cols = ws.ws_col;
        }
#endif
    }

    void BuildScaledFrame(int frame, int targetWidth, int targetHeight, std::vector<std::string>& out) const
    {
        int srcHeight = kSpinnerLineCount;
        int srcWidth = GetFrameWidth(frame);
        if (targetWidth < 1)
            targetWidth = 1;
        if (targetHeight < 1)
            targetHeight = 1;
        out.clear();
        out.reserve(targetHeight);
        for (int y = 0; y < targetHeight; ++y)
        {
            int srcY = (y * srcHeight) / targetHeight;
            const char* srcLine = INNOVA_SPINNER_FRAMES[frame][srcY];
            int srcLineWidth = static_cast<int>(strlen(srcLine));
            std::string line;
            line.reserve(targetWidth);
            for (int x = 0; x < targetWidth; ++x)
            {
                int srcX = (x * srcWidth) / targetWidth;
                char ch = ' ';
                if (srcX < srcLineWidth)
                    ch = srcLine[srcX];
                line.push_back(ch);
            }
            out.push_back(line);
        }
    }

    void Stop()
    {
        if (!fEnabled)
            return;

        fStop = true;
        if (spinnerThread.joinable())
            spinnerThread.join();
        Clear();
    }

    void Clear()
    {
        int lines = nPrintedLines > 0 ? nPrintedLines : kSpinnerLineCount;
        for (int i = 0; i < lines; ++i)
        {
            fprintf(stderr, "\r\033[2K");
            if (i + 1 < lines)
                fprintf(stderr, "\n");
        }
        if (lines > 1)
            fprintf(stderr, "\033[%dA", lines - 1);
        fprintf(stderr, "\r");
        fflush(stderr);
    }

    void PrintFrame(int frame)
    {
        int rows = 0;
        int cols = 0;
        GetTerminalSize(rows, cols);
        int srcHeight = kSpinnerLineCount;
        int srcWidth = GetFrameWidth(frame);
        int maxRows = rows > 1 ? rows - 1 : rows;
        int maxCols = cols > 0 ? cols : srcWidth;
        double scale = 1.0;
        if ((maxRows > 0 && srcHeight > maxRows) || (maxCols > 0 && srcWidth > maxCols))
        {
            double scaleH = maxRows > 0 ? static_cast<double>(maxRows) / srcHeight : 1.0;
            double scaleW = maxCols > 0 ? static_cast<double>(maxCols) / srcWidth : 1.0;
            scale = scaleH < scaleW ? scaleH : scaleW;
            if (scale > 1.0)
                scale = 1.0;
        }
        int targetHeight = static_cast<int>(srcHeight * scale + 0.5);
        int targetWidth = static_cast<int>(srcWidth * scale + 0.5);
        if (targetHeight < 2)
            targetHeight = 2;
        if (targetWidth < 2)
            targetWidth = 2;
        if (nPrintedLines > 0 && nPrintedLines != targetHeight)
            Clear();
        if (targetHeight != srcHeight || targetWidth != srcWidth)
        {
            std::vector<std::string> scaled;
            BuildScaledFrame(frame, targetWidth, targetHeight, scaled);
            for (int i = 0; i < targetHeight; ++i)
                fprintf(stderr, "\r\033[2K%s\n", scaled[i].c_str());
        } else
        {
            for (int i = 0; i < kSpinnerLineCount; ++i)
                fprintf(stderr, "\r\033[2K%s\n", INNOVA_SPINNER_FRAMES[frame][i]);
        }
        nPrintedLines = targetHeight;
        fprintf(stderr, "\033[%dA", targetHeight);
        fflush(stderr);
    }

    void Run()
    {
        int frame = 0;
        while (!fStop)
        {
            PrintFrame(frame);
            frame = (frame + 1) % INNOVA_SPINNER_FRAME_COUNT;
            MilliSleep(97);
        }
    }

    bool fEnabled;
    std::atomic<bool> fStop;
    std::thread spinnerThread;
    int nPrintedLines;
};
}

bool AppInit(int argc, char* argv[])
{
    bool fRet = false;
    bool cleanExit = false;
    try
    {
        //
        // Parameters
        //
        // If Qt is used, parameters/bitcoin.conf are parsed in qt/bitcoin.cpp's main()
        ParseParameters(argc, argv);
        if (!fs::is_directory(GetDataDir(false)))
        {
            fprintf(stderr, "Error: Specified directory does not exist\n");
            return false;
        };
        ReadConfigFile(mapArgs, mapMultiArgs);

        if (mapArgs.count("-?") || mapArgs.count("--help"))
        {
            // First part of help message is specific to bitcoind / RPC client
            std::string strUsage = _("Innova version") + " " + FormatFullVersion() + "\n\n" +
                _("Usage:") + "\n" +
                  "  innovad [options]                     " + "\n" +
                  "  innovad [options] <command> [params]  " + _("Send command to -server or innovad") + "\n" +
                  "  innovad [options] help                " + _("List commands") + "\n" +
                  "  innovad [options] help <command>      " + _("Get help for a command") + "\n";

            strUsage += "\n" + HelpMessage();

            fprintf(stdout, "%s", strUsage.c_str());
            return false;
        };

        // Command-line RPC
        for (int i = 1; i < argc; i++)
            if (!IsSwitchChar(argv[i][0]) && !boost::algorithm::istarts_with(argv[i], "innova:"))
                fCommandLine = true;

        if (fCommandLine)
        {
            int ret = CommandLineRPC(argc, argv);
            exit(ret);
        };

#if !defined(WIN32) && !defined(QT_GUI)
    fDaemon = GetBoolArg("-daemon", false);
    if (fDaemon)
    {
        pid_t pid = fork();
        if (pid < 0)
        {
            fprintf(stderr, "Error: fork() returned %d errno %d\n", pid, errno);
            return false;
        }
        if (pid > 0)
        {
            CreatePidFile(GetPidFile(), pid);
            // POSIX daemonize: the parent's only job is to record the child's
            // pid, then terminate IMMEDIATELY without running C++ static/global
            // destructors.  Returning to main() here would let the parent run
            // static destructors; at the instant of fork() a global recursive
            // mutex may have been held by another thread, so destroying a
            // (still-locked) mutex fires the boost recursive_mutex assertion /
            // glibc teardown noise.  _exit() skips static destruction entirely.
            _exit(0);
        }

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS |
                         OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
        RAND_poll();
#endif

        pid_t sid = setsid();
        if (sid < 0)
            fprintf(stderr, "Error: setsid() returned %d errno %d\n", sid, errno);
    }
#endif

        CStartupSpinner startupSpinner;
        fRet = AppInit2WithOutcome(cleanExit);
    } catch (std::exception& e)
    {
        PrintException(&e, "AppInit()");
    } catch (...)
    {
        PrintException(NULL, "AppInit()");
    };
    if (!fRet)
    {
        if (!cleanExit)
            shutdownExitStatus.store(EXIT_FAILURE);
        Shutdown(NULL);
    }

    return fRet;
}

extern void noui_connect();
int main(int argc, char* argv[])
{
    bool fRet = false;

    // Connect bitcoind signal handlers
    noui_connect();

    fRet = AppInit(argc, argv);

    if (fRet && fDaemon)
        return 0;

    return 1;
}
#endif

bool static InitError(const std::string &str)
{
    uiInterface.ThreadSafeMessageBox(str, _("Innova"), CClientUIInterface::OK | CClientUIInterface::MODAL);
    return false;
}

bool static InitWarning(const std::string &str)
{
    uiInterface.ThreadSafeMessageBox(str, _("Innova"), CClientUIInterface::OK | CClientUIInterface::ICON_EXCLAMATION | CClientUIInterface::MODAL);
    return true;
}


bool static Bind(const CService &addr, bool fError = true)
{
    if (IsLimited(addr))
        return false;

    std::string strError;
    if (!BindListenPort(addr, strError))
    {
        if (fError)
            return InitError(strError);
        return false;
    };
    return true;
}

// Core-specific options shared between UI and daemon
std::string HelpMessage()
{
    string strUsage = _("Options:") + "\n" +
        "  -?                     " + _("This help message") + "\n" +
        "  -conf=<file>           " + _("Specify configuration file (default: innova.conf)") + "\n" +
        "  -pid=<file>            " + _("Specify pid file (default: innovad.pid)") + "\n" +
        "  -datadir=<dir>         " + _("Specify data directory") + "\n" +
        "  -wallet=<dir>          " + _("Specify wallet file (within data directory)") + "\n" +
        "  -dbcache=<n>           " + _("Set database cache size in megabytes (default: 300)") + "\n" +
        "  -dblogsize=<n>         " + _("Set database disk log size in megabytes (default: 100)") + "\n" +
        "  -timeout=<n>           " + _("Specify connection timeout in milliseconds (default: 5000)") + "\n" +
        "  -proxy=<ip:port>       " + _("Connect through socks proxy") + "\n" +
        "  -socks=<n>             " + _("Select the version of socks proxy to use (4-5, default: 5)") + "\n" +
        "  -tor=<ip:port>         " + _("Use proxy to reach tor hidden services (default: same as -proxy)") + "\n"
        "  -dns                   " + _("Allow DNS lookups for -addnode, -seednode and -connect") + "\n" +
        "  -port=<port>           " + _("Listen for connections on <port> (default: 14530 or testnet: 15539)") + "\n" +
        "  -maxconnections=<n>    " + _("Maintain at most <n> connections to peers (default: 125)") + "\n" +
        "  -maxuploadtarget=<n>   " + _("Set a max upload target for your INN node, 100 = 100MB (default: 0 unlimited)") + "\n" +
        "  -addnode=<ip>          " + _("Add a node to connect to and attempt to keep the connection open") + "\n" +
        "  -connect=<ip>          " + _("Connect only to the specified node(s)") + "\n" +
        "  -seednode=<ip>         " + _("Connect to a node to retrieve peer addresses, and disconnect") + "\n" +
        "  -externalip=<ip>       " + _("Specify your own public address") + "\n" +
        "  -onlynet=<net>         " + _("Only connect to nodes in network <net> (IPv4, IPv6 or Tor)") + "\n" +
        "  -discover              " + _("Discover own IP address (default: 1 when listening and no -externalip)") + "\n" +
        "  -listen                " + _("Accept connections from outside (default: 1 if no -proxy or -connect)") + "\n" +
        "  -bind=<addr>           " + _("Bind to given address. Use [host]:port notation for IPv6") + "\n" +
        "  -dnsseed               " + _("Find peers using DNS lookup (default: 1)") + "\n" +
        "  -onionseed             " + _("Find peers using .onion seeds (default: 0 unless -connect)") + "\n" +
        "  -nativetor=<n>         " + _("Enable or disable Native Tor Onion Node (default: 0)") +
        "  -staking               " + _("Stake your coins to support network and gain reward (default: 1)") + "\n" +
        "  -stakingmode=<mode>    " + _("Staking mode: transparent, cold (default: transparent)") + "\n" +

        "\n" + _("SPV (Light Client) options:") + "\n" +
        "  -spv                   " + _("Run in SPV mode (light client, headers only)") + "\n" +
        "  -spvstartheight=<n>    " + _("Start SPV mode from block height <n> (default: 0)") + "\n" +
        "  -hybridspv             " + _("Run in hybrid SPV mode (optimized for constrained devices like Pi)") + "\n" +
        "  -maxheaders=<n>       " + _("Maximum block headers to keep in memory in SPV mode (default: 50000)") + "\n" +
        "  -ibdheadersobserve    " + _("Observe an ordered IBD header frontier without changing block requests") + "\n" +
        "  -ibdheaderscheduler  " + _("Select IBD block requests from the ordered header window (experimental)") + "\n" +
        "  -regtestibd          " + _("Enable experimental normal IBD evaluation on regtest") + "\n" +
        "  -spvutxocachesize=<n> " + _("Maximum SPV UTXO cache entries (default: 10000, Pi: 1000)") + "\n" +
        "  -cnsyncslots=<n>      " + _("Collateral node slots reserved for sync during IBD (default: 4)") + "\n" +
        "  -rpcratelimit=<n>     " + _("RPC requests per second per IP (0=disabled, default: 100)") + "\n" +
        "  -minstakeinterval=<n>  " + _("Minimum time in seconds between successful stakes (default: 30)") + "\n" +
        "  -minersleep=<n>        " + _("Milliseconds between stake attempts. Lowering this param will not result in more stakes. (default: 1000)") + "\n" +
        "  -synctime              " + _("Sync time with other nodes. Disable if time on your system is precise e.g. syncing with NTP (default: 1)") + "\n" +
        "  -cppolicy              " + _("Sync checkpoints policy (default: strict)") + "\n" +
        "  -banscore=<n>          " + _("Threshold for disconnecting misbehaving peers (default: 100)") + "\n" +
        "  -bantime=<n>           " + _("Number of seconds to keep misbehaving peers from reconnecting (default: 86400)") + "\n" +
        "  -softbantime=<n>       " + _("Number of seconds to keep soft banned peers from reconnecting (default: 3600)") + "\n" +
        "  -maxreceivebuffer=<n>  " + _("Maximum per-connection receive buffer, <n>*1000 bytes (default: 5000)") + "\n" +
        "  -maxsendbuffer=<n>     " + _("Maximum per-connection send buffer, <n>*1000 bytes (default: 1000)") + "\n" +
#ifdef USE_UPNP
#if USE_UPNP
        "  -upnp                  " + _("Use UPnP to map the listening port (default: 1 when listening)") + "\n" +
#else
        "  -upnp                  " + _("Use UPnP to map the listening port (default: 0)") + "\n" +
#endif
#endif
        "  -detachdb              " + _("Detach block and address databases. Increases shutdown time (default: 0)") + "\n" +
        "  -paytxfee=<amt>        " + _("Fee per KB to add to transactions you send") + "\n" +
        "  -mininput=<amt>        " + _("When creating transactions, ignore inputs with value less than this (default: 0.01)") + "\n" +
#ifdef QT_GUI
        "  -server                " + _("Accept command line and JSON-RPC commands") + "\n" +
#endif
#if !defined(WIN32) && !defined(QT_GUI)
        "  -daemon                " + _("Run in the background as a daemon and accept commands") + "\n" +
#endif
        "  -testnet               " + _("Use the test network") + "\n" +
        "  -regtest               " + _("Enter regression test mode (instant blocks, no stake age)") + "\n" +
        "  -debug                 " + _("Output extra debugging information. Implies all other -debug* options") + "\n" +
        "  -debugnet              " + _("Output extra network debugging information") + "\n" +
        "  -debugchain            " + _("Output extra blockchain debugging information") + "\n" +
        "  -blockrequesttrace=<n> " + _("Trace anomalous block request lifecycles (default: 0)") + "\n" +
        "  -ibdstallwatchdog=<n> " + _("Rotate silent IBD peers / re-issue when no block arrives for the stall window (default: 1)") + "\n" +
        "  -ibdstallwindow=<n> " + _("IBD stall watchdog window in seconds, minimum 30 (default: 90)") + "\n" +
        "  -headersserveddedup=<0|1> " + _("Suppress duplicate getheaders responses per peer within an 8s window (default: 0)") + "\n" +
        "  -getblocksservedinvzero=<0|1> " + _("Suppress repeated zero-consumption getblocks->inv replies per strict-inbound peer (default: 0)") + "\n" +
        "  -getblocksservedinvgrace=<n> " + _("Min served-window age (seconds) before zero-consumption suppression may fire (default: 60)") + "\n" +
        "  -getblocksservedinvminitems=<n> " + _("Min cumulative served inv items before zero-consumption suppression may fire (default: 2000)") + "\n" +
        "  -getblocksservedinvstreak=<n> " + _("Consecutive zero-consumption getblocks required for a peer with no such history (default: 3)") + "\n" +
        "  -getblocksservedinvreentry=<n> " + _("Required zero-consumption streak for a peer with prior history (default: 1)") + "\n" +
        "  -getblocksservedinvwindow=<n> " + _("Max recently-served windows retained per peer (default: 8)") + "\n" +
        "  -getblocksservedinvexpiry=<n> " + _("Recently-served window expiry in seconds (default: 120)") + "\n" +
        "  -blockrequesttracehash=<hash> " + _("Limit block request tracing to one block hash (requires -blockrequesttrace)") + "\n" +
        "  -continuitybreakms=<n> " + _("Min no-connect gap (ms) before the one-shot FIRST_CONTINUITY_BREAK event fires (requires -blockrequesttrace, default: 60000)") + "\n" +
        "  -ibdefficiencytrace=<0|1> " + _("Trace IBD block efficiency counters (default: 0)") + "\n" +
        "  -getdatablockbudget=<n> " + _("Max MSG_BLOCK requests served per ProcessGetData invocation (clamped to 1..64; default: 1 = legacy one-block-per-call)") + "\n" +
        "  -ibdactivepathtrace=<0|1> " + _("Trace IBD active-path throughput (IBD_ACTIVE_1S, IBD_SLOW_BLOCK, IBD_STATE_TRACE; default: 0)") + "\n" +
        "  -ibdblocklatency=<0|1> " + _("Per-block GETDATA-to-CONNECT latency decomposition (IBD_BLOCKLAT_1S; default: 0)") + "\n" +
        "  -ibdblocklatencycsv=<file> " + _("Write the per-block IBD block-latency CSV dump at shutdown (default: empty = no CSV, summary only)") + "\n" +
        "  -ibdforensic=<0|1> " + _("Record per-getdata-batch block-request instrumentation (batch id, seq, mark/receive/timeout times, hashContinue, re-requests; default: 0)") + "\n" +
        "  -pinglifecycletrace=<0|1> " + _("Trace ping/pong lifecycle (PING_LIFECYCLE, PING_LIFECYCLE_1S) to attribute pingtime/pingwait gaps; observation only, default: 0)") + "\n" +
        "  -ibdforensicpath=<file> " + _("Write the ibdforensic per-hash CSV dump and summary to this file at shutdown (default: empty = summary only)") + "\n" +
        "  -ibdactiveslowthresholdms=<n> " + _("Slow-phase threshold for IBD_SLOW_BLOCK events in milliseconds (default: 50)") + "\n" +
        "  -ibdmaxactiveperpeer=<n> " + _("Experimental IBD per-peer active request window (floor of the scaled W/min(N,4) budget); clamped to [1,2048], zero/negative/non-numeric falls back to default (default: 128)") + "\n" +
        "  -ibdblockwindow=<n> " + _("Experimental ordered-IBD block request window W (heights ahead of frontier held as candidate work); clamped to [512,16384], zero/negative/non-numeric falls back to default (default: 8192)") + "\n" +
        "  -ibddivfuture=<0|1> " + _("Experimental IBD future-supply diversification: route a bounded fraction of deferred future candidates to other eligible peers instead of always re-requesting the announcer (default: 0)") + "\n" +
        "  -ibddivfrac=<d> " + _("Max fraction of deferred future candidates that may leave the announcer lane when the announcer still has window capacity; clamped to [0,1] (default: 0.15)") + "\n" +
        "  -getinfosyncprobe=<n> " + _("Log cached P2P state before, during, and after getinfo (default: 0)") + "\n" +
        "  -rpcperftrace=<n>     " + _("Trace getinfo/getmininginfo RPC performance (default: 0)") + "\n" +
        "  -synclockdiagnostics=<n> " + _("Log long sync-related lock waits and holds (default: 0)") + "\n" +
        "  -synclockthresholdms=<n> " + _("Lock diagnostic threshold in milliseconds (default: 250)") + "\n" +
        "  -syncstalltimeout=<n> " + _("Seconds without chain progress before sync recovery (default: 15)") + "\n" +
        "  -syncstallcooldown=<n> " + _("Initial recovery cooldown in seconds; failures back off exponentially (default: 15)") + "\n" +
        "  -ibdsemrecover=<0|1> " + _("Enable semantic IBD health diagnostics only; does not change recovery behavior (default: 0)") + "\n" +
        "  -ibdminprogressrate=<d> " + _("Semantic arm threshold: minimum mean per-second tip progress rate (requires -ibdsemrecover, default: 0.2)") + "\n" +
        "  -ibdorphandom=<d> " + _("Semantic arm threshold: orphan-dominance fraction of received blocks (requires -ibdsemrecover, default: 0.5)") + "\n" +
        "  -ibdfutilereject=<d> " + _("Semantic arm threshold: max reject-futility fraction of received blocks (requires -ibdsemrecover, default: 0.2)") + "\n" +
        "  -ibdgapmin=<n> " + _("Semantic arm threshold: minimum confirmed peer height gap (requires -ibdsemrecover, default: 5000)") + "\n" +
        "  -logtimestamps         " + _("Prepend debug output with timestamp") + "\n" +
        "  -shrinkdebugfile       " + _("Shrink debug.log file on client startup (default: 1 when no -debug)") + "\n" +
        "  -printtoconsole        " + _("Send trace/debug info to console instead of debug.log file") + "\n" +
#ifdef WIN32
        "  -printtodebugger       " + _("Send trace/debug info to debugger") + "\n" +
#endif
        "  -rpcuser=<user>        " + _("Username for JSON-RPC connections") + "\n" +
        "  -rpcpassword=<pw>      " + _("Password for JSON-RPC connections") + "\n" +
        "  -rpcport=<port>        " + _("Listen for JSON-RPC connections on <port> (default: 14531 or testnet: 15531)") + "\n" +
        "  -rpcallowip=<ip>       " + _("Allow JSON-RPC connections from specified IP address") + "\n" +
        "  -rpcconnect=<ip>       " + _("Send commands to node running on <ip> (default: 127.0.0.1)") + "\n" +
        "  -disablerpchelp        " + _("Disable full RPC command listing in help (security)") + "\n" +
        "  -blocknotify=<cmd>     " + _("Execute command when the best block changes (%s in cmd is replaced by block hash)") + "\n" +
        "  -walletnotify=<cmd>    " + _("Execute command when a wallet transaction changes (%s in cmd is replaced by TxID)") + "\n" +
        "  -confchange            " + _("Require a confirmations for change (default: 0)") + "\n" +
        "  -enforcecanonical      " + _("Enforce transaction scripts to use canonical PUSH operators (default: 1)") + "\n" +
        "  -alertnotify=<cmd>     " + _("Execute command when a relevant alert is received (%s in cmd is replaced by message)") + "\n" +
        "  -upgradewallet         " + _("Upgrade wallet to latest format") + "\n" +
        "  -keypool=<n>           " + _("Set key pool size to <n> (default: 100)") + "\n" +
        "  -miningaddress=<addr>  " + _("Have PoW mining pay the block reward to this address instead of a keypool key (address may be external; invalid address aborts startup)") + "\n" +
        "  -pfprefetch=<n>        " + _("Bounded parallel prevout prefetch worker count (0 = serial, max 8; default: 0)") + "\n" +
        "  -disablewallet        " + _("Run without a local wallet: wallet.dat is not created, opened or modified; wallet RPCs are disabled with a diagnostic; CPU mining requires -miningaddress") + "\n" +
        "  -rescan                " + _("Rescan the block chain for missing wallet transactions") + "\n" +
        "  -rescanfull            " + _("With -rescan, ignore the wallet birthday and scan the whole chain (recovers keys imported with a later timestamp)") + "\n" +
        "  -zapwallettxes         " + _("Clear list of wallet transactions (diagnostic tool; implies -rescan)") + "\n" +
        "  -salvagewallet         " + _("Attempt to recover private keys from a corrupt wallet.dat") + "\n" +
        "  -checkblocks=<n>       " + _("How many blocks to check at startup (default: 2500, 0 = all)") + "\n" +
        "  -checklevel=<n>        " + _("How thorough the block verification is (0-6, default: 1)") + "\n" +
        "  -loadblock=<file>      " + _("Imports blocks from external blk000?.dat file") + "\n" +

        "\n" + _("Block creation options:") + "\n" +
        "  -blockminsize=<n>      "   + _("Set minimum block size in bytes (default: 0)") + "\n" +
        "  -blockmaxsize=<n>      "   + _("Set maximum block size in bytes (default: 250000)") + "\n" +
        "  -blockprioritysize=<n> "   + _("Set maximum size of high-priority/low-fee transactions in bytes (default: 27000)") + "\n" +
        "  -maxorphantx=<n>       "   + strprintf(_("Keep at most <n> unconnectable transactions in memory (default: %u)"), DEFAULT_MAX_ORPHAN_TRANSACTIONS) + "\n" +
        "  -maxorphanblocks=<n>   "   + strprintf(_("Keep at most <n> unconnectable blocks in memory (default: %u)"), DEFAULT_MAX_ORPHAN_BLOCKS) + "\n" +
        "  -maxmempool=<n>        "   + strprintf(_("Keep the transaction memory pool below <n> megabytes (default: %u)"), DEFAULT_MAX_MEMPOOL_SIZE) + "\n" +

        "\n" + _("SSL options: (see the Bitcoin Wiki for SSL setup instructions)") + "\n" +
        "  -rpcssl                                  " + _("Use OpenSSL (https) for JSON-RPC connections") + "\n" +
        "  -rpcsslcertificatechainfile=<file.cert>  " + _("Server certificate file (default: server.cert)") + "\n" +
        "  -rpcsslprivatekeyfile=<file.pem>         " + _("Server private key (default: server.pem)") + "\n" +
        "  -rpcsslciphers=<ciphers>                 " + _("Acceptable ciphers (default: TLSv1+HIGH:!SSLv2:!aNULL:!eNULL:!AH:!3DES:@STRENGTH)") + "\n" +

        "\n" + _("Collateralnode options:") + "\n" +
        "  -collateralnode=<n>            " + _("Enable the client to act as a collateralnode (0-1, default: 0)") + "\n" +
        "  -mnconf=<file>             " + _("Specify collateralnode configuration file (default: collateralnode.conf)") + "\n" +
        "  -cnconflock=<n>            " + _("Lock collateralnodes from collateralnode configuration file (default: 1)") + "\n" +
        "  -collateralnodeprivkey=<n>     " + _("Set the collateralnode private key") + "\n" +
        "  -collateralnodeaddr=<n>        " + _("Set external address:port to get to this collateralnode (example: address:port)") + "\n" +
        "  -collateralnodeoutpoint=<n>    " + _("Self-contained local CN: set the exact collateral outpoint (txid-vout); this outpoint is never locked/unlocked by the CN lifecycle") + "\n" +
        "  -collateralnodeminprotocol=<n> " + _("Ignore collateralnodes less than version (example: 70007; default : 0)") + "\n";

    return strUsage;
}

/** Sanity checks
 *  Ensure that Bitcoin is running in a usable environment with all
 *  necessary library support.
 */
bool InitSanityCheck(void)
{
    if(!ECC_InitSanityCheck())
    {
        InitError("OpenSSL appears to lack support for elliptic curve cryptography. For more "
                  "information, visit https://en.bitcoin.it/wiki/OpenSSL_and_EC_Libraries");
        return false;
    };

    // TODO: remaining sanity checks, see #4081

    return true;
}

/** Initialize bitcoin.
 *  @pre Parameters should be parsed and config file should be read.
 */
// ---- STARTUP PHASE TRACE (perf/startup-phase-timing) -----------------------
// Gated diagnostic: -startuptrace=1 prints one monotonic marker per startup
// phase. Strictly additive: with the flag absent there is no output and no
// measurable work (one cached map lookup per marker). Used to attribute cold
// vs warm startup on real chain data; never touches consensus, storage
// formats, or the loading order itself.
static int64_t g_startupTraceBegin = 0;
static int64_t g_startupTracePrev = 0;
static void StartupTrace(const char* phase)
{
    if (!GetBoolArg("-startuptrace", false))
        return;
    const int64_t now = GetTimeMillis();
    if (g_startupTraceBegin == 0)
    {
        g_startupTraceBegin = now;
        g_startupTracePrev = now;
    }
    // -startupio=1 (diagnostic, strictly additive): the same phase marker also
    // carries /proc/self/io read counters, so the read-amplification invariants
    // (BOOT-003/BOOT-004) can be attributed per phase instead of guessed from a
    // process-wide total. One cached arg lookup per marker when off.
    if (GetBoolArg("-startupio", false))
    {
        unsigned long long syscr = 0, rchar = 0, read_bytes = 0;
        FILE* iof = fopen("/proc/self/io", "rb");
        if (iof)
        {
            char line[256];
            while (fgets(line, sizeof(line), iof))
            {
                if (!strncmp(line, "syscr:", 6)) syscr = strtoull(line + 6, NULL, 10);
                else if (!strncmp(line, "rchar:", 6)) rchar = strtoull(line + 6, NULL, 10);
                else if (!strncmp(line, "read_bytes:", 11)) read_bytes = strtoull(line + 11, NULL, 10);
            }
            fclose(iof);
        }
        printf("STARTUP_TRACE %-34s since_prev=%8" PRId64"ms total=%8" PRId64"ms syscr=%llu rchar=%llu read_bytes=%llu\n",
               phase, now - g_startupTracePrev, now - g_startupTraceBegin, syscr, rchar, read_bytes);
    }
    else
    printf("STARTUP_TRACE %-34s since_prev=%8" PRId64"ms total=%8" PRId64"ms\n",
           phase, now - g_startupTracePrev, now - g_startupTraceBegin);
    fflush(stdout);
    g_startupTracePrev = now;
}

bool AppInit2()
{
    bool cleanExit = false;
    return AppInit2WithOutcome(cleanExit);
}

static bool AppInit2WithOutcome(bool& cleanExit)
{
    StartupTrace("appinit2_begin");
    // ********************************************************* Step 1: setup
#ifdef _MSC_VER
    // Turn off Microsoft heap dump noise
    _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_WARN, CreateFileA("NUL", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, 0));
#endif
#if _MSC_VER >= 1400
    // Disable confusing "helpful" text message on abort, Ctrl-C
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
#ifdef WIN32
    // Enable Data Execution Prevention (DEP)
    // Minimum supported OS versions: WinXP SP3, WinVista >= SP1, Win Server 2008
    // A failure is non-critical and needs no further attention!
#ifndef PROCESS_DEP_ENABLE
// We define this here, because GCCs winbase.h limits this to _WIN32_WINNT >= 0x0601 (Windows 7),
// which is not correct. Can be removed, when GCCs winbase.h is fixed!
#define PROCESS_DEP_ENABLE 0x00000001
#endif
    typedef BOOL (WINAPI *PSETPROCDEPPOL)(DWORD);
    PSETPROCDEPPOL setProcDEPPol = (PSETPROCDEPPOL)GetProcAddress(GetModuleHandleA("Kernel32.dll"), "SetProcessDEPPolicy");
    if (setProcDEPPol != NULL) setProcDEPPol(PROCESS_DEP_ENABLE);
#endif
#ifndef WIN32
    umask(077);

    // Clean shutdown on SIGTERM
    struct sigaction sa;
    sa.sa_handler = HandleSIGTERM;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    // Reopen debug.log on SIGHUP
    struct sigaction sa_hup;
    sa_hup.sa_handler = HandleSIGHUP;
    sigemptyset(&sa_hup.sa_mask);
    sa_hup.sa_flags = 0;
    sigaction(SIGHUP, &sa_hup, NULL);
#endif

    if (!CheckDiskSpace())
        return false;

    // ********************************************************* Step 2: parameter interactions

    nNodeLifespan = GetArg("-addrlifespan", 7);
    fUseFastIndex = GetBoolArg("-fastindex", true);
    nMinStakeInterval = std::max((int64_t)0, std::min((int64_t)600, GetArg("-minstakeinterval", 30)));
    nMinerSleep = std::max((int64_t)100, std::min((int64_t)60000, GetArg("-minersleep", 5000)));

    // P2P user-agent ban filter: log how many entries are enforced this startup.
    LogEnforcedUABanFilterCount();

    // Largest block you're willing to create (adaptive sizing, default half of ceiling)
    nBlockMaxSize = GetArg("-blockmaxsize", ADAPTIVE_BLOCK_CEILING / 2);
    nBlockMaxSize = std::max((unsigned int)1000, std::min((unsigned int)(ADAPTIVE_BLOCK_CEILING - 1000), nBlockMaxSize));

    // How much of the block should be dedicated to high-priority transactions,
    // included regardless of the fees they pay
    nBlockPrioritySize = GetArg("-blockprioritysize", 27000);
    nBlockPrioritySize = std::min(nBlockMaxSize, nBlockPrioritySize);

    // Minimum block size you want to create; block will be filled with free transactions
    // until there are no more or the block reaches this size:
    nBlockMinSize = GetArg("-blockminsize", 0);
    nBlockMinSize = std::min(nBlockMaxSize, nBlockMinSize);

    // Fee-per-kilobyte amount considered the same as "free"
    // Be careful setting this: if you set it to zero then
    // a transaction spammer can cheaply fill blocks using
    // 1-innovai-fee transactions. It should be set above the real
    // cost to you of processing a transaction.
    if (mapArgs.count("-mintxfee"))
        ParseMoney(mapArgs["-mintxfee"], nMinTxFee);

    if (fDebug)
        printf("nMinerSleep %u\n", nMinerSleep);

    CheckpointsMode = Checkpoints::STRICT;
    std::string strCpMode = GetArg("-cppolicy", "strict");

    if (strCpMode == "strict")
        CheckpointsMode = Checkpoints::STRICT;

    if (strCpMode == "advisory")
        CheckpointsMode = Checkpoints::ADVISORY;

    if (strCpMode == "permissive")
        CheckpointsMode = Checkpoints::PERMISSIVE;

    nDerivationMethodIndex = 0;

    fTestNet = GetBoolArg("-testnet");
    fRegTest = GetBoolArg("-regtest");

    if (fTestNet && fRegTest)
    {
        return InitError(_("Cannot use -testnet and -regtest together"));
    }

    if (fRegTest)
    {
        SoftSetBoolArg("-dnsseed", false);
        SoftSetBoolArg("-onionseed", false);
        SoftSetBoolArg("-listen", true);
    }

    // Optional fixed PoW mining payout (-miningaddress): validate ONCE here,
    // after the network flags are known and before any miner/template consumer
    // can run, and fail closed. An invalid, empty or foreign-network address
    // must abort startup rather than silently falling back to a generated
    // keypool key (the legacy path). With the option absent, nothing changes.
    {
        std::string strMiningAddressError;
        const bool fMiningAddressSet = mapArgs.count("-miningaddress") > 0;
        const std::string strMiningAddress = fMiningAddressSet ? mapArgs["-miningaddress"]
                                                                : std::string();
        if (!ValidateMiningPayoutOption(fMiningAddressSet, strMiningAddress, strMiningAddressError))
            return InitError(strMiningAddressError);
    }

    // Optional bounded parallel prevout prefetch (-pfprefetch=N, 0=serial, max 8).
    // Validate ONCE at startup and fail closed on malformed/out-of-range values;
    // the mempool check path re-parses the same mapArgs entry for worker count.
    if (mapArgs.count("-pfprefetch"))
    {
        const std::string strPfPrefetch = mapArgs["-pfprefetch"];
        char* pfEnd = NULL;
        errno = 0;
        const long pfVal = strtol(strPfPrefetch.c_str(), &pfEnd, 10);
        if (strPfPrefetch.empty() || pfEnd == strPfPrefetch.c_str() || *pfEnd != '\0' ||
            errno == ERANGE || pfVal < 0 || pfVal > 8)
            return InitError(strprintf(_("Invalid -pfprefetch=%s: expected integer 0..8"), strPfPrefetch.c_str()));
    }

    // -disablewallet: -disablewallet -- full node without the local wallet.
    // Fail closed on wallet-only options and inconsistent mining configuration.
    fDisableWallet = GetBoolArg("-disablewallet", false);
    if (fDisableWallet)
    {
#if defined(QT_GUI)
        return InitError(_("-disablewallet is supported by innovad (headless) only; the Qt GUI requires a local wallet"));
#endif
        static const char* kWalletOnlyOpts[] = {
            "-zapwallettxes", "-rescan", "-rescanfull", "-upgradewallet", "-salvagewallet",
            "-wallet", "-keypool", "-detachdb", "-spv", "-hybridspv", "-collateralnodeprivkey",
            "-collateralnodepaymentskey", NULL
        };
        for (int i = 0; kWalletOnlyOpts[i] != NULL; ++i)
            if (mapArgs.count(kWalletOnlyOpts[i]))
                return InitError(strprintf(_("-disablewallet cannot be combined with %s (wallet-only option)"), kWalletOnlyOpts[i]));
        if (mapArgs.count("-staking") && GetBoolArg("-staking", true))
            return InitError(_("-disablewallet disables proof-of-stake staking (it requires local keys); remove -staking=1"));
        // -gen: only an explicit mining enable needs a payout address. Absence of -gen,
        // -gen=0, stopping the miner and getgenerate must all work without a wallet.
        {
            const bool fGenPresent = mapArgs.count("-gen") > 0;
            int nGenThreads = 0;
            std::string strGenError;
            const GenConfigParseResult genCfg =
                ParseGenConfigValue(fGenPresent ? GetArg("-gen", "") : "", fGenPresent, &nGenThreads, &strGenError);
            if (genCfg == GEN_CONFIG_ENABLED && sMinerFixedPayoutScript.empty())
                return InitError(_("-disablewallet requires -miningaddress=<address> to enable CPU mining (-gen)"));
        }
    }

    fCNLock = GetBoolArg("-cnconflock");



    if (mapArgs.count("-bind"))
    {
        // when specifying an explicit binding address, you want to listen on it
        // even when -connect or -proxy is specified
        SoftSetBoolArg("-listen", true);
    }

    if (mapArgs.count("-connect") && mapMultiArgs["-connect"].size() > 0)
    {
        // when only connecting to trusted nodes, do not seed via DNS, or listen by default
        SoftSetBoolArg("-dnsseed", false);
        SoftSetBoolArg("-listen", false);
        SoftSetBoolArg("-onionseed", false);
    }

    if (mapArgs.count("-proxy"))
    {
        // to protect privacy, do not listen by default if a proxy server is specified
        SoftSetBoolArg("-listen", false);
    }

    if (!GetBoolArg("-listen", true))
    {
        // do not map ports or try to retrieve public IP when not listening (pointless)
        SoftSetBoolArg("-upnp", false);
        SoftSetBoolArg("-discover", false);
    }

    if (mapArgs.count("-externalip"))
    {
        // if an explicit public IP is specified, do not try to find others
        SoftSetBoolArg("-discover", false);
    }

    if (GetBoolArg("-salvagewallet"))
    {
        // Rewrite just private keys: rescan to find transactions
        SoftSetBoolArg("-rescan", true);
    }

    // -zapwallettx implies a rescan
    if (GetBoolArg("-zapwallettxes", false)) {
        if (SoftSetBoolArg("-rescan", true))
            printf("AppInit2 : parameter interaction: -zapwallettxes=1 -> setting -rescan=1\n");
    }

    // Process Collateralnode config
    std::string err;
    collateralnodeConfig.read(err);
    if (!err.empty())
        InitError("error while parsing collateralnode.conf Error: " + err);

    if (mapArgs.count("-connect") && mapMultiArgs["-connect"].size() > 0) {
        // when only connecting to trusted nodes, do not seed via DNS, or listen by default
        if (SoftSetBoolArg("-dnsseed", false))
            InitWarning(_("AppInit2 : parameter interaction: -connect set -> setting -dnsseed=0\n"));
        if (SoftSetBoolArg("-listen", false))
            InitWarning(_("AppInit2 : parameter interaction: -connect set -> setting -listen=0\n"));
    }
    // ********************************************************* Step 3: parameter-to-internal-flags

    fDebug = GetBoolArg("-debug");

    // - debug implies fDebug*, unless otherwise specified, except net/fs since they are -really- noisy.
    if (fDebug)
    {
        SoftSetBoolArg("-debugfs", false);
        SoftSetBoolArg("-debugchain", true);
    };

    fDebugNet = GetBoolArg("-debugnet");
    fDebugNet = GetBoolArg("-debugnet");
    fDebugChain = GetBoolArg("-debugchain");

    fDisableStealth = GetBoolArg("-disablestealth"); // force-disable stealth transaction scanning

    fSPVMode = GetBoolArg("-spv", false);
    fIbdHeadersObserve = GetBoolArg("-ibdheadersobserve", false);
    fIbdHeaderScheduler = GetBoolArg("-ibdheaderscheduler", false);
    fRegTestIbd = GetBoolArg("-regtestibd", false);
    nSPVStartHeight = GetArg("-spvstartheight", 0);
    fHybridSPV = GetBoolArg("-hybridspv", false);

    if (fHybridSPV)
    {
        printf("Hybrid SPV mode enabled - headers + wallet blocks only\n");
        printf("  Optimized for low-memory devices (Pi Zero/3, 256-512MB RAM)\n");
        fSPVMode = true;
        fSPVHeadersOnly = false;
        fSPVStakingEnabled = GetBoolArg("-staking", true);

        // Constrained device defaults: reduce memory footprint
        if (!mapArgs.count("-dbcache"))
            SoftSetArg("-dbcache", "50");
        if (!mapArgs.count("-maxconnections"))
            SoftSetArg("-maxconnections", "16");
        if (!mapArgs.count("-maxmempool"))
            SoftSetArg("-maxmempool", "10");       // 10MB mempool (vs 300MB default)
        if (!mapArgs.count("-maxorphantx"))
            SoftSetArg("-maxorphantx", "10");       // Reduce orphan tx limit
        if (!mapArgs.count("-maxorphanblocks"))
            SoftSetArg("-maxorphanblocks", "100");  // Reduce orphan block limit

        // Header pruning: keep only recent headers to save memory
        int nMaxHeaders = GetArg("-maxheaders", 50000);
        printf("  Max headers in memory: %d\n", nMaxHeaders);
        printf("  Mempool limit: %s MB\n", GetArg("-maxmempool", "10").c_str());
        printf("  Staking: %s\n", fSPVStakingEnabled ? "enabled" : "disabled");
    }
    else if (fSPVMode)
    {
        printf("SPV mode enabled - operating as light client\n");
        fSPVHeadersOnly = true;
        SoftSetBoolArg("-staking", false);
        SoftSetBoolArg("-listen", false);

        if (!mapArgs.count("-maxmempool"))
            SoftSetArg("-maxmempool", "10");
        if (!mapArgs.count("-maxorphantx"))
            SoftSetArg("-maxorphantx", "10");
    }

    {
        string strStakingMode = GetArg("-stakingmode", "transparent");
        LOCK(cs_stakingMode);
        if (strStakingMode == "cold" || strStakingMode == "2")
            nStakingMode = STAKE_COLD;
        else if (strStakingMode == "transparent" || strStakingMode == "0")
            nStakingMode = STAKE_TRANSPARENT;
        else
        {
            printf("WARNING: Unknown -stakingmode '%s', using transparent\n", strStakingMode.c_str());
            nStakingMode = STAKE_TRANSPARENT;
        }
    }

    if (!fDisableWallet)
        bitdb.SetDetach(GetBoolArg("-detachdb", false));

#if !defined(WIN32) && !defined(QT_GUI)
    fDaemon = GetBoolArg("-daemon");
#else
    fDaemon = false;
#endif

    if (fDaemon)
        fServer = true;
    else
        fServer = GetBoolArg("-server");

    /* force fServer when running without GUI */
#if !defined(QT_GUI)
    fServer = true;
#endif
    fPrintToConsole = GetBoolArg("-printtoconsole");
    fPrintToDebugger = GetBoolArg("-printtodebugger");
    fLogTimestamps = GetBoolArg("-logtimestamps");
    if (!InitBlockRequestTrace(
            GetBoolArg("-blockrequesttrace", false),
            GetArg("-blockrequesttracehash", "")))
    {
        return InitError(_(
            "Invalid -blockrequesttracehash (expected 64 hexadecimal characters)"));
    }
    InitIBDEfficiencyTrace(GetBoolArg("-ibdefficiencytrace", false));
    InitProcessBlockRejectTrace(GetBoolArg("-processblockrejecttrace", false));
    InitGetDataBlockBudget(GetArg("-getdatablockbudget", 1));
    InitHeadersServedDedup(GetBoolArg("-headersserveddedup", false));
    InitGetBlocksServedInvZero(GetBoolArg("-getblocksservedinvzero", false));
    InitAcceptBlockRejectTrace(GetBoolArg("-acceptblockrejecttrace", false));
    ibdactivepath::InitIBDActivePathTrace(
        GetBoolArg("-ibdactivepathtrace", false));

    // -blockaccepttrace (default OFF): opt-in block-acceptance diagnostics.
    // It reuses the existing named SYNC_LOCK phase timers, adds the record-store
    // read counters and starts the stall ticker, so a long acceptance hold names
    // its own stage and records.dat read volume instead of needing perf/gdb.
    if (GetBoolArg("-blockaccepttrace", false))
    {
        blockacctrace::SetEnabled(true);
        mapArgs["-synclockdiagnostics"] = "1";
        if (!mapArgs.count("-synclockphasethresholdms"))
            mapArgs["-synclockphasethresholdms"] = "250";
        blockacctrace::StartTicker(2000, 5000, 30000);
        printf("BLOCKACCTRACE enabled: phase diagnostics (threshold=%s ms) + record-read counters + stall ticker\n",
               mapArgs["-synclockphasethresholdms"].c_str());
        fflush(stdout);
    }
    else
    {
        blockacctrace::SetEnabled(false);
    }
    // -p2pstallwatch (default OFF): progress-based P2P watchdog (see net.cpp).
    if (GetBoolArg("-p2pstallwatch", false))
        printf("P2PSTALLWATCH enabled: progress-based peer retry (progress=%llds, max_attempts=%d)\n",
               (long long)pp2p::STALL_PROGRESS_SEC, pp2p::STALL_MAX_ATTEMPTS);
    p2pprop::SetEnabled(GetBoolArg("-p2pprop", false));
    txlat::SetEnabled(GetBoolArg("-txlat", false));
    ibdblocklatency::SetEnabled(
        GetBoolArg("-ibdblocklatency", false),
        GetArg("-ibdblocklatencycsv", ""));
    ibdforensic::SetEnabled(
        GetBoolArg("-ibdforensic", false),
        GetArg("-ibdforensicpath", ""));
    InitPingLifecycleTrace(GetBoolArg("-pinglifecycletrace", false));
    ibdexptrace::SetEnabled(GetBoolArg("-ibdexptrace", false));

    {
        const int64_t nSemRecover = GetArg("-ibdsemrecover", 0);
        if (nSemRecover != 0 && nSemRecover != 1)
        {
            return InitError(_(
                "Invalid -ibdsemrecover (expected 0 or 1)"));
        }
        if (!ibdsemantic::SetEnabled((int)nSemRecover))
        {
            return InitError(_(
                "Invalid -ibdsemrecover (expected 0 or 1)"));
        }
    }

    if (mapArgs.count("-timeout"))
    {
        int nNewTimeout = GetArg("-timeout", 5000);
        if (nNewTimeout > 0 && nNewTimeout < 600000)
            nConnectTimeout = nNewTimeout;
    };

    if (mapArgs.count("-paytxfee"))
    {
        if (!ParseMoney(mapArgs["-paytxfee"], nTransactionFee))
            return InitError(strprintf(_("Invalid amount for -paytxfee=<amount>: '%s'"), mapArgs["-paytxfee"].c_str()));
        if (nTransactionFee > 0.25 * COIN)
            InitWarning(_("Warning: -paytxfee is set very high! This is the transaction fee you will pay if you send a transaction."));
    };

    fConfChange = GetBoolArg("-confchange", false);
    fEnforceCanonical = GetBoolArg("-enforcecanonical", true);

    if (mapArgs.count("-mininput"))
    {
        if (!ParseMoney(mapArgs["-mininput"], nMinimumInputValue))
            return InitError(strprintf(_("Invalid amount for -mininput=<amount>: '%s'"), mapArgs["-mininput"].c_str()));
    };

    // ********************************************************* Step 4: application initialization: dir lock, daemonize, pidfile, debug log
    // Sanity check
    if (!InitSanityCheck())
        return InitError(_("Initialization sanity check failed. Innova is shutting down."));

    std::string strDataDir = GetDataDir().string();
    std::string strWalletFileName = GetArg("-wallet", "wallet.dat");

    // strWalletFileName must be a plain filename without a directory
    fs::path walletPath(strWalletFileName);
    if (strWalletFileName != (walletPath.stem().string() + walletPath.extension().string()))
        return InitError(strprintf(_("Wallet %s resides outside data directory %s."), strWalletFileName.c_str(), strDataDir.c_str()));

    // Make sure only a single Innova process is using the data directory.
    fs::path pathLockFile = GetDataDir() / ".lock";
    FILE* file = fopen(pathLockFile.string().c_str(), "a"); // empty lock file; created if it doesn't exist.
    if (file)
        fclose(file);

    static boost::interprocess::file_lock lock(pathLockFile.string().c_str());
    if (!lock.try_lock())
        return InitError(strprintf(_("Cannot obtain a lock on data directory %s. Innova is probably already running."), strDataDir.c_str()));

    if (GetBoolArg("-shrinkdebugfile", !fDebug))
        ShrinkDebugFile();
    printf("\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n");
    printf("Innova version %s (%s)\n", FormatFullVersion().c_str(), CLIENT_DATE.c_str());
#if (OPENSSL_VERSION_NUMBER < 0x10100000L) //WIP OpenSSL 1.0.x only, OpenSSL 1.1 not supported yet
    printf("Using OpenSSL version %s\n", SSLeay_version(SSLEAY_VERSION));
#else
    printf("Using OpenSSL version %s\n", OpenSSL_version(OPENSSL_VERSION));
#endif

    printf("Using Boost Version %d.%d.%d\n", BOOST_VERSION / 100000, BOOST_VERSION / 100 % 1000, BOOST_VERSION % 100);

    if (!fLogTimestamps)
        printf("Startup time: %s\n", DateTimeStrFormat("%x %H:%M:%S", GetTime()).c_str());
    printf("Default data directory %s\n", GetDefaultDataDir().string().c_str());
    printf("Used data directory %s\n", strDataDir.c_str());
    std::ostringstream strErrors;

    if (mapArgs.count("-collateralnodepaymentskey")) // collateralnode payments priv key
    {
        if (!collateralnodePayments.SetPrivKey(GetArg("-collateralnodepaymentskey", "")))
            return InitError(_("Unable to sign collateralnode payment winner, wrong key?"));
    }

    //ignore collateralnodes below protocol version
    CCollateralNode::minProtoVersion = GetArg("-collateralnodeminprotocol", MIN_MN_PROTO_VERSION);

    // Added maxuploadtarget=MB Tries to keep outbound traffic under the given target (in MiB per 24h), 0 = no limit
    if (mapArgs.count("-maxuploadtarget")) {
        CNode::SetMaxOutboundTarget(GetArg("-maxuploadtarget", 0)*1024*1024);
    }

    if (fDaemon)
        fprintf(stdout, "Innova server starting\n");

    int64_t nStart;
    int64_t nStart2;


    // ********************************************************* Step 5: verify database integrity

    uiInterface.InitMessage(_("Verifying database integrity..."));

    if (fDisableWallet)
    {
        printf("Wallet disabled (-disablewallet): wallet database step skipped; wallet.dat is not opened or modified\n");
    }
    else
    {
    if (!bitdb.Open(GetDataDir()))
    {
        string msg = strprintf(_("Error initializing database environment %s!"
                                 " To recover, BACKUP THAT DIRECTORY, then remove"
                                 " everything from it except for wallet.dat."), strDataDir.c_str());
        return InitError(msg);
    }

    if (GetBoolArg("-salvagewallet"))
    {
        // Recover readable keypairs:
        if (!CWalletDB::Recover(bitdb, strWalletFileName, true))
            return false;
    };

    if (fs::exists(GetDataDir() / strWalletFileName))
    {
        CDBEnv::VerifyResult r = bitdb.Verify(strWalletFileName, CWalletDB::Recover);
        if (r == CDBEnv::RECOVER_OK)
        {
            string msg = strprintf(_("Warning: wallet.dat corrupt, data salvaged!"
                                     " Original wallet.dat saved as wallet.{timestamp}.bak in %s; if"
                                     " your balance or transactions are incorrect you should"
                                     " restore from a backup."), strDataDir.c_str());
            uiInterface.ThreadSafeMessageBox(msg, _("Innova"), CClientUIInterface::OK | CClientUIInterface::ICON_EXCLAMATION | CClientUIInterface::MODAL);
        };

        if (r == CDBEnv::RECOVER_FAIL)
            return InitError(_("wallet.dat corrupt, salvage failed"));
    };
    } // !fDisableWallet

    // ********************************************************* Step 6: network initialization

    nBloomFilterElements = GetArg("-bloomfilterelements", 1536);

    int nSocksVersion = GetArg("-socks", 5);

    if (nSocksVersion != 4 && nSocksVersion != 5)
        return InitError(strprintf(_("Unknown -socks proxy version requested: %i"), nSocksVersion));

    {
        if (mapArgs.count("-onlynet"))
        {
            std::set<enum Network> nets;
            for (std::string snet : mapMultiArgs["-onlynet"])
            {
                enum Network net = ParseNetwork(snet);
                if (net == NET_UNROUTABLE)
                    return InitError(strprintf(_("Unknown network specified in -onlynet: '%s'"), snet.c_str()));
                nets.insert(net);
            };
            for (int n = 0; n < NET_MAX; n++)
            {
                enum Network net = (enum Network)n;
                if (!nets.count(net))
                    SetLimited(net);
            };
        };

        CService addrProxy;
        bool fProxy = false;
        if (mapArgs.count("-proxy"))
        {
            addrProxy = CService(mapArgs["-proxy"], 9089);
            if (!addrProxy.IsValid())
                return InitError(strprintf(_("Invalid -proxy address: '%s'"), mapArgs["-proxy"].c_str()));

            if (!IsLimited(NET_IPV4))
                SetProxy(NET_IPV4, addrProxy, nSocksVersion);
            if (nSocksVersion > 4)
            {
                if (!IsLimited(NET_IPV6))
                    SetProxy(NET_IPV6, addrProxy, nSocksVersion);
                SetNameProxy(addrProxy, nSocksVersion);
            };
            fProxy = true;
        };

        // -tor can override normal proxy, -notor disables tor entirely
        if (!(mapArgs.count("-tor") && mapArgs["-tor"] == "0") && (fProxy || mapArgs.count("-tor")))
        {
            CService addrOnion;
            if (!mapArgs.count("-tor"))
                addrOnion = addrProxy;
            else
                addrOnion = CService(mapArgs["-tor"], onion_port);

            if (!addrOnion.IsValid())
                return InitError(strprintf(_("Invalid -tor address: '%s'"), mapArgs["-tor"].c_str()));
            SetProxy(NET_TOR, addrOnion, 5);
            SetReachable(NET_TOR);
        };

    };

    // see Step 2: parameter interactions for more information about these
    {
        fNoListen = !GetBoolArg("-listen", true);
        fDiscover = GetBoolArg("-discover", true);
    };

    fNameLookup = GetBoolArg("-dns", true);
#ifdef USE_UPNP
    fUseUPnP = GetBoolArg("-upnp", USE_UPNP);
#endif

    bool fBound = false;
    {
        if (!fNoListen)
        {
            std::string strError;
            if (mapArgs.count("-bind"))
            {
                for (std::string strBind : mapMultiArgs["-bind"]) {
                    CService addrBind;
                    if (!Lookup(strBind.c_str(), addrBind, GetListenPort(), false))
                        return InitError(strprintf(_("Cannot resolve -bind address: '%s'"), strBind.c_str()));
                    fBound |= Bind(addrBind);
                }
            } else
            {
                struct in_addr inaddr_any;
                inaddr_any.s_addr = INADDR_ANY;
                if (!IsLimited(NET_IPV6))
                    fBound |= Bind(CService(in6addr_any, GetListenPort()), false);
                if (!IsLimited(NET_IPV4))
                    fBound |= Bind(CService(inaddr_any, GetListenPort()), !fBound);
            };
            if (!fBound)
                return InitError(_("Failed to listen on any port. Use -listen=0 if you want this."));
        };
    };


    if (mapArgs.count("-externalip"))
    {
        for (string strAddr : mapMultiArgs["-externalip"])
        {
            CService addrLocal(strAddr, GetListenPort(), fNameLookup);
            if (!addrLocal.IsValid())
                return InitError(strprintf(_("Cannot resolve -externalip address: '%s'"), strAddr.c_str()));
            AddLocal(CService(strAddr, GetListenPort(), fNameLookup), LOCAL_MANUAL);
        };
    };

    if (mapArgs.count("-reservebalance")) // ppcoin: reserve balance amount
    {
        if (!ParseMoney(mapArgs["-reservebalance"], nReserveBalance))
        {
            InitError(_("Invalid amount for -reservebalance=<amount>"));
            return false;
        };
    };

    if (mapArgs.count("-checkpointkey")) // ppcoin: checkpoint master priv key
    {
        if (!Checkpoints::SetCheckpointPrivKey(GetArg("-checkpointkey", "")))
            InitError(_("Unable to sign checkpoint, wrong checkpointkey?\n"));
    };

    for (string strDest : mapMultiArgs["-seednode"])
        AddOneShot(strDest);

    // ********************************************************* Step 6.5: Bootstrap download (optional)

    if (Bootstrap::IsNeeded(GetDataDir()))
    {
        bool fGetBootstrap = GetBoolArg("-getbootstrap", false);
        bool fNoBootstrap = GetBoolArg("-nobootstrap", false);

        if (!fNoBootstrap && !fGetBootstrap && !fDaemon)
        {
#ifdef QT_GUI
            fGetBootstrap = false;
#else
            printf("\n");
            printf("===============================================================\n");
            printf("  Innova Core - First Time Setup\n");
            printf("===============================================================\n");
            printf("\n");
            printf("  No blockchain data found. How would you like to sync?\n\n");
            printf("  [1] Download bootstrap (faster, ~4GB download)\n");
            printf("  [2] Sync from genesis block (slower, full verification)\n");
            printf("\n");
            printf("  Enter choice [1/2]: ");
            fflush(stdout);

            char choice = '2';
            if (scanf(" %c", &choice) != 1) {
                choice = '2';
            }
            fGetBootstrap = (choice == '1');
#endif
        }

        if (fGetBootstrap)
        {
            std::string url = GetArg("-bootstrapurl", "");
            printf("\n");

            int64_t lastPercent = -1;
            auto progressCallback = [&lastPercent](int64_t downloaded, int64_t total) {
                if (total > 0) {
                    int64_t percent = static_cast<int64_t>((static_cast<double>(downloaded) / total) * 100.0);
                    if (percent > 100) percent = 100;
                    if (percent < 0) percent = 0;
                    if (percent != lastPercent && percent % 5 == 0) {
                        printf("Bootstrap download: %lld%% (%lld MB / %lld MB)\n",
                               (long long)percent,
                               (long long)(downloaded / 1048576),
                               (long long)(total / 1048576));
                        fflush(stdout);
                        lastPercent = percent;
                    }
                }
            };

            if (!Bootstrap::DownloadAndApply(url, GetDataDir(), progressCallback))
            {
                printf("Bootstrap download failed. Starting normal sync from genesis block.\n");
            }
            printf("\n");
        }
    }

    // ********************************************************* Step 7: load blockchain

    if (!fDisableWallet && !bitdb.Open(GetDataDir()))
    {
        string msg = strprintf(_("Error initializing database environment %s!"
                                 " To recover, BACKUP THAT DIRECTORY, then remove"
                                 " everything from it except for wallet.dat."), strDataDir.c_str());
        return InitError(msg);
    };

    StartupTrace("dbenv_open");
    if (GetBoolArg("-loadblockindextest"))
    {
        const std::string v2Root = ResolveBlockIndexV2Root(
            GetArg("-blockindexv2authoritative", ""), GetDataDir().string());
        std::string loadErr;
        if (!InitBlockIndexAuthoritative(v2Root, &loadErr))
            return InitError(strprintf("Block Index V2 load failed: %s", loadErr.c_str()));
        // core (defect): PrintBlockTree() asserts cs_main; the
        // diagnostic entry points must hold it exactly like production callers do.
        LOCK(cs_main);
        PrintBlockTree();
        cleanExit = true;
        return false;
    };

    // HARD GATE #1: READ-ONLY mainnet differential verify, reusing the
    // production CTxDB::LoadBlockIndex (read-only "r" open). Exits cleanly.
    if (GetBoolArg("-stakemodifierverify", false))
    {
        const std::string v2Root = ResolveBlockIndexV2Root(
            GetArg("-blockindexv2authoritative", ""), GetDataDir().string());
        std::string loadErr;
        if (!InitBlockIndexAuthoritative(v2Root, &loadErr))
            return InitError(strprintf("Block Index V2 load failed: %s", loadErr.c_str()));
        VerifyStakeModifierDifferential();
        cleanExit = true;
        return false;
    };

    uiInterface.InitMessage(_("Loading block index..."));
    printf("Loading block index...\n");
    nStart = GetTimeMillis();
    StartupTrace("blockindex_begin");

    // S2.0 BI-V2 AUTHORITATIVE STARTUP: arm the legacy-index-open guard here, at
    // the true start of the production authoritative block-index load (after the
    // developer-only -loadblockindextest / -stakemodifierverify early-exit
    // diagnostics, which are not part of production startup). In V2 store mode
    // (-s16openstore) the block index must come exclusively from Block Index V2,
    // so the guard FAILS CLOSED on any legacy LevelDB (txleveldb) open during the
    // V2 startup path. Non-V2 startup leaves the guard disarmed (byte-for-byte).

    // ---- PM1-P0-07b (C2/C4): SINGLE normal production startup ownership ----
    // The durable ownership commit point is the existing logical CURRENT marker.
    // Normal production authority is Block Index V2 ONLY: the startup ownership
    // classifier decides, the C2 native bootstrap/migration substrate creates or
    // migrates the durable generation, and InitBlockIndexAuthoritative boots from
    // it. The legacy txleveldb store remains an ACTIVE runtime database for its
    // still-required namespaces (and the R3 compatibility mirror) but is NEVER
    // consulted as block-index authority. -blockindexv2authoritative is an
    // explicit diagnostic OVERRIDE of the root only; normal production
    // correctness does not depend on it. Fail-closed: NO legacy fallback.
    // Native V2 store startup (datadir contract) -- set by the ownership
    // classification below and consumed by the Store3A open.
    bool v2NativeStoreStartup = false;
    {
        const std::string v2Root = ResolveBlockIndexV2Root(
            GetArg("-blockindexv2authoritative", ""), GetDataDir().string());

        BlockIndexStartupOwnershipDecision own;
        std::string ownErr;
        if (!ClassifyBlockIndexStartupOwnership(v2Root, GetDataDir().string(), &own, &ownErr))
            return InitError(strprintf("Block index startup ownership classification failed: %s", ownErr.c_str()));
        printf("BLOCK_INDEX_STARTUP_OWNERSHIP state=%s legacyPresent=%d legacyReadable=%d "
               "unpublished=%d v2Current=%d root=%s\n",
               BlockIndexStartupOwnershipStateName(own.state),
               own.legacyPresent ? 1 : 0, own.legacyReadable ? 1 : 0,
               own.unpublishedArtifacts ? 1 : 0, (int)own.v2CurrentStatus, v2Root.c_str());

        // Native V2 must not NEED an external store path: the approved datadir
        // contract puts Store3A at <datadir>/chainstate and auto-creates it. Record
        // that this startup is a native V2 one so the Store3A open below can
        // default to that path instead of silently leaving V2 WITHOUT any UTXO
        // store (which was the real reason a flag-less run fell back to a legacy
        // txleveldb). Legacy-migration states are deliberately NOT included: their
        // path stays exactly as before.
        v2NativeStoreStartup =
            (own.state == BLOCK_INDEX_STARTUP_OWNERSHIP_V2_AUTHORITATIVE ||
             own.state == BLOCK_INDEX_STARTUP_OWNERSHIP_EMPTY_NEW);

        // S2.0 BI-V2 AUTHORITATIVE STARTUP + P2 EMPTY_DATADIR: in V2 store mode
        // (-s16openstore) the block index MUST come exclusively from Block Index
        // V2 — never from a legacy migration (LEGACY_MIGRATION_REQUIRED), a
        // present-but-corrupt V2 generation (FATAL_CORRUPTION / V2_RECOVERY), or
        // any replay that would READ the legacy LevelDB txindex/blockindex
        // (prohibited; the guard rejects the open). Two ownership states are
        // permissible:
        //   * V2_AUTHORITATIVE  — an existing, validated BI-V2 generation (normal
        //     restart / continuation);
        //   * EMPTY_NEW         — a clean empty datadir: the native genesis
        //     bootstrap below (PrepareNativeBlockIndexGeneration) builds the very
        //     first generation from the SINGLE canonical genesis record WITHOUT
        //     reading any legacy store (blockindex_native_bootstrap.cpp EMPTY_NEW
        //     path is legacy-free), so it is safe and is the P2 target scenario
        //     (empty datadir -> genesis-to-tip IBD).
        // Everything else refuses startup — EXCEPT LEGACY_MIGRATION_REQUIRED with
        // the explicit operator opt-in -blockindexv2migrate=1: then the EXISTING
        // migration substrate (PrepareNativeBlockIndexGeneration ->
        // SnapshotLegacyBlockIndexDb + BlockIndexGenerationBuilderLM -> publish ->
        // select) runs below, and the ownership state is RE-CLASSIFIED: startup
        // requires V2_AUTHORITATIVE after the migration. Default remains
        // fail-closed byte-for-byte (today's behaviour).
        const bool fOptInMigration = GetBoolArg("-blockindexv2migrate", false);
        printf("BLOCK_INDEX_STARTUP_MIGRATE_OPTIN flag=%d state=%s\n",
               fOptInMigration ? 1 : 0,
               BlockIndexStartupOwnershipStateName(own.state));
        if (own.state != BLOCK_INDEX_STARTUP_OWNERSHIP_V2_AUTHORITATIVE &&
            own.state != BLOCK_INDEX_STARTUP_OWNERSHIP_EMPTY_NEW &&
            !(own.state == BLOCK_INDEX_STARTUP_OWNERSHIP_LEGACY_MIGRATION_REQUIRED && fOptInMigration))
            return InitError(strprintf(
                "Store3A V2 authoritative FAIL-CLOSED: Block Index V2 ownership is %s (%s), not "
                "V2_AUTHORITATIVE or EMPTY_NEW. In V2 store mode (-s16openstore) the block index "
                "must already exist as an authoritative Block Index V2, or the datadir must be "
                "clean so the native genesis bootstrap builds the first generation (no legacy "
                "migration/import permitted in V2). The legacy txindex must not be migrated or "
                "replayed at startup. For an EXISTING legacy datadir run ONCE with "
                "-blockindexv2migrate=1 (and -blockindexmigratesrc=<abs path> if the legacy "
                "LevelDB is not at <datadir>/txleveldb). The migration is a one-shot operator "
                "action: after it completes, restart WITHOUT the flag and the node runs on "
                "Block Index V2 only. No legacy fallback.",
                BlockIndexStartupOwnershipStateName(own.state), own.detail.c_str()));

        if (own.state == BLOCK_INDEX_STARTUP_OWNERSHIP_EMPTY_NEW ||
            (own.state == BLOCK_INDEX_STARTUP_OWNERSHIP_LEGACY_MIGRATION_REQUIRED && fOptInMigration))
        {
            std::string prepErr;
            if (PrepareNativeBlockIndexGeneration(v2Root, GetDataDir().string(), own.state, &prepErr,
                                                  GetArg("-blockindexmigratesrc", ""))
                != BLOCK_INDEX_NATIVE_PREPARE_OK)
                return InitError(strprintf("Block index V2 native bootstrap failed (%s): %s",
                                           BlockIndexStartupOwnershipStateName(own.state), prepErr.c_str()));
            printf("BLOCK_INDEX_STARTUP_NATIVE_PREPARE state=%s durable CURRENT published\n",
                   BlockIndexStartupOwnershipStateName(own.state));
        }
        else if (own.state != BLOCK_INDEX_STARTUP_OWNERSHIP_V2_AUTHORITATIVE)
        {
            return InitError(strprintf("Block index startup ownership state %s is fatal; refusing startup (no legacy fallback)",
                                       BlockIndexStartupOwnershipStateName(own.state)));
        }
        // For the migration path: RE-CLASSIFY and REQUIRE V2_AUTHORITATIVE.
        if (own.state == BLOCK_INDEX_STARTUP_OWNERSHIP_LEGACY_MIGRATION_REQUIRED)
        {
            BlockIndexStartupOwnershipDecision own2;
            std::string own2Err;
            if (!ClassifyBlockIndexStartupOwnership(v2Root, GetDataDir().string(), &own2, &own2Err))
                return InitError(strprintf("Block index post-migration classification failed: %s", own2Err.c_str()));
            printf("BLOCK_INDEX_STARTUP_MIGRATION_RESULT pre_migration=%s post_migration=%s "
                   "unpublished=%d v2Current=%d generation=%llu detail=%s\n",
                   BlockIndexStartupOwnershipStateName(own.state),
                   BlockIndexStartupOwnershipStateName(own2.state),
                   own2.unpublishedArtifacts ? 1 : 0, (int)own2.v2CurrentStatus,
                   (unsigned long long)own2.v2Generation, own2.detail.c_str());
            if (own2.state != BLOCK_INDEX_STARTUP_OWNERSHIP_V2_AUTHORITATIVE)
                return InitError(strprintf(
                    "Block index V2 migration did not reach V2_AUTHORITATIVE (post-migration state is %s: %s). Failing closed: no legacy fallback.",
                    BlockIndexStartupOwnershipStateName(own2.state), own2.detail.c_str()));
            printf("BLOCK_INDEX_STARTUP_MIGRATION_OK legacy -> V2_AUTHORITATIVE (gen=%llu)\n",
                   (unsigned long long)own2.v2Generation);
            v2NativeStoreStartup = true; // migration result is a native V2 startup
        }

        // One-shot deterministic re-derivation of the generation content root.
        // The V2 generation-binding domain belongs to V2; a datadir whose
        // generation was bound under a different domain fails the full root
        // check below ("authoritative generation root mismatch"). This explicit
        // operator action recomputes the root from the generation's own canonical
        // files and republishes it. It is idempotent, refuses a generation that
        // fails any structural check, and re-validates end-to-end; the normal
        // startup validation below still decides whether the node may start.
        if (own.state == BLOCK_INDEX_STARTUP_OWNERSHIP_V2_AUTHORITATIVE &&
            GetBoolArg("-blockindexrebindbinding", false))
        {
            BlockIndexCurrentRecord rebindCur;
            std::string rebindErr;
            if (BlockIndexGenerationManager::ReadCurrent(v2Root, &rebindCur, &rebindErr) !=
                BLOCK_INDEX_LIFECYCLE_OK)
                return InitError(strprintf("-blockindexrebindbinding: CURRENT unreadable: %s",
                                           rebindErr.c_str()));
            unsigned char oldBinding[32];
            unsigned char newBinding[32];
            if (BlockIndexGenerationManager::RebindGenerationContentBinding(
                    v2Root, rebindCur.generation, oldBinding, newBinding, &rebindErr) !=
                BLOCK_INDEX_LIFECYCLE_OK)
                return InitError(strprintf(
                    "-blockindexrebindbinding: generation %llu content-root re-derivation FAILED: %s",
                    (unsigned long long)rebindCur.generation, rebindErr.c_str()));
            printf("BLOCK_INDEX_REBIND generation=%llu old_root=%s new_root=%s status=REBOUND\n",
                   (unsigned long long)rebindCur.generation,
                   HexStr(oldBinding, oldBinding + 32).c_str(),
                   HexStr(newBinding, newBinding + 32).c_str());
        }

        std::string authErr;
        if (!InitBlockIndexAuthoritative(v2Root, &authErr))
            return InitError(strprintf(
                "Block Index V2 authoritative startup failed: %s%s", authErr.c_str(),
                authErr.find("generation root mismatch") != std::string::npos
                    ? " (the generation content root does not match the V2 generation-binding "
                      "domain: run ONCE with -blockindexrebindbinding=1 to deterministically "
                      "re-derive the derived metadata from the generation's canonical files, "
                      "then restart without the flag)"
                    : ""));
        printf(" block index (authoritative) %" PRId64"ms\n", GetTimeMillis() - nStart);
        StartupTrace("blockindex_authoritative_loaded");

        // MS-ANCHOR: verify the persisted cumulative money supply against the
        // INDEPENDENT block-data anchors before any RPC consumer can report it.
        // A violation does not stop the node (availability; the block index and
        // UTXO state are intact and the accumulator is derived accounting), but
        // it is published through the verification state so `moneysupply` is
        // never presented as a successful, plausible value again.
        {
            std::string msAnchorDetail;
            const bool msAnchorOk = VerifyMoneySupplyAnchors(nBestHeight, &msAnchorDetail);
            printf("SUPPLY_ANCHOR startup height=%d verdict=%s ok=%d detail=%s\n",
                   nBestHeight,
                   MoneySupplyVerificationName(GetMoneySupplyVerification()),
                   msAnchorOk ? 1 : 0, msAnchorDetail.c_str());
            fflush(stdout);
            StartupTrace("money_supply_anchor_checked");
        }

        // V2-R2B (FIX A): load the persisted synchronized checkpoint into the
        // process checkpoint authority. The legacy startup did this inside
        // CTxDB::LoadBlockIndex (txdb-leveldb.cpp), which the V2 authoritative
        // startup deliberately bypasses (blockindex_authoritative_startup.cpp);
        // without it Checkpoints::hashSyncCheckpoint stayed 0 and, once
        // IsInitialBlockDownload() became false, CheckSync() rejected EVERY
        // candidate block (tip frozen, miner threads idle). Semantics:
        //   * ABSENT key -> hashSyncCheckpoint stays 0 = "no synchronized
        //     checkpoint" (canonical ppcoin). NEVER a genesis substitution.
        //   * CORRUPT key -> fail startup (durable authority inconsistency).
        //
        // V2-R3 (ROUND-2 P0, genesis-checkpoint establishment — LEGACY CREATION
        // PARITY, NOT A FALLBACK): legacy LoadBlockIndex established the
        // synchronized checkpoint ONCE at chain CREATION, in its
        // mapBlockIndex.empty() branch, via WriteSyncCheckpoint(hashGenesis)
        // right after the genesis was accepted (main.cpp:10101-10122). It was a
        // durable, persisted write gated on FIRST BOOT ONLY; every later boot
        // then LOADED the persisted value (or ABSENT left 0). The V2
        // authoritative path invokes that same creation branch implicitly
        // through the EMPTY_NEW native bootstrap, but never performed the
        // checkpoint half, so a fresh datadir booted with
        // hashSyncCheckpoint == 0 forever — and once IBD ended,
        // CheckSync's "no synchronized checkpoint" rejection froze the tip
        // again (the production freeze, in its fresh-boot form).
        //
        // The repair reproduces the legacy CREATION event exactly, one time,
        // with an EXPLICIT persisted write + in-memory publish + log, and it
        // fires ONLY on the one GENUINELY-NEW boot (fresh chain: active tip is
        // the genesis anchor AND no durable checkpoint exists). It is
        // structurally incapable of firing when a real checkpoint is persisted
        // (the create branch requires LOADED==SYNC_CHECKPOINT_ABSENT) or on a
        // non-empty chain (the create branch requires baseTipHeight == 0 and
        // hashBestChain == genesis) — never a genesis substitution and never a
        // re-creation over existing authority.
        //
        // RESIDUAL DEGENERATE STATE (documented, fail-closed): a persisted-DB
        // ABSENT value paired with a NON-empty chain (active tip above genesis)
        // is unreachable on any legacy-created chain, because legacy persisted
        // the genesis checkpoint in the same commit as chain creation; on the
        // V2 path the EMPTY_NEW bootstrap persists it through this block too.
        // If it is nevertheless observed, authority consistency is questionable
        // but the chain is NOT new, so re-creating is wrong and treating 0 as
        // "no synchronized checkpoint" is post-FIX-A behavior. We boot with a
        // LOUD warning (0 = canonical no-checkpoint) rather than an
        // InitError: the canonical value is defined, CheckSync keeps enforcing
        // its descendant rule against 0 through its error path, and refusing
        // to boot could make an otherwise-recoverable operational mistake
        // unrecoverable. If the operator disagrees, the documented remedy is a
        // controlled restart with a repaired legacy DB — not our choice here.
        {
            uint256 hashSyncCheckpointLoaded = uint256(0);
            std::string ckptErr;
            const SyncCheckpointLoadStatus ckptStatus =
                Checkpoints::LoadPersistedSyncCheckpoint(hashSyncCheckpointLoaded, &ckptErr);
            if (ckptStatus == SYNC_CHECKPOINT_CORRUPT)
                return InitError(strprintf("V2 startup: persisted synchronized checkpoint is corrupt: %s", ckptErr.c_str()));
            Checkpoints::hashSyncCheckpoint = hashSyncCheckpointLoaded;
            if (ckptStatus == SYNC_CHECKPOINT_ABSENT)
                printf("V2 startup: no persisted synchronized checkpoint; hashSyncCheckpoint=0 (no synchronized checkpoint established)\n");
            else
                printf("V2 startup: synchronized checkpoint loaded %s\n",
                       Checkpoints::hashSyncCheckpoint.ToString().c_str());

            // ROUND-2 P0: one-time genesis-checkpoint establishment on a
            // GENUINELY NEW chain (legacy creation parity; see the block
            // comment above). The helper re-verifies the persisted-status /
            // base-tip / best-hash preconditions itself, so a real persisted
            // checkpoint can never be overwritten and a non-empty chain can
            // never be re-created over. Only REJECTED_PRECONDITION and
            // ERROR fail startup; NOT_APPLICABLE (persisted checkpoint
            // present) and RESIDUAL_ABSENT_ON_NONEMPTY (documented loud
            // pass-through) proceed with the canonical value.
            std::string estErr;
            const Checkpoints::SyncCheckpointEstablishmentResult est =
                Checkpoints::EstablishGenesisCheckpoint(
                    ckptStatus,
                    pindexGenesisBlock ? pindexGenesisBlock->GetBlockHash() : uint256(0),
                    AuthoritativeBaseTipHeight(),
                    hashBestChain,
                    &estErr);
            if (est == Checkpoints::SYNC_CHECKPOINT_ESTABLISHMENT_REJECTED_PRECONDITION ||
                est == Checkpoints::SYNC_CHECKPOINT_ESTABLISHMENT_ERROR)
                return InitError(strprintf("V2 startup: genesis checkpoint establishment failed: %s",
                                           estErr.c_str()));
        }
    }

authoritative_startup_ready:
    (void)0;

    // R3 (PM1-P0-03): if a previous run crashed or failed between the V2
    // authority commit and the legacy compatibility-mirror update, the legacy
    // view may lag the V2 authority. V2 wins: deterministically re-mirror it.
    // the single-writer contract (A): the single-writer executor is the ONLY path that writes the
    // authoritative tip. An explicit -bpmsinglewriter=0 stops the node here
    // instead of silently running the alternative direct path. Checked for every
    // startup mode, because the flag no longer selects anything anywhere.
    {
        std::string strSWErr;
        if (!BpmCheckSingleWriterPolicy(strSWErr))
            return InitError(strSWErr);
        printf("single-writer executor is the only authority writer (enforced)\n");
        fflush(stdout);
    }

    if (g_fAuthoritativeStartup)
    {
        std::string mirrorErr;
        if (!ReconcileOperatorInvalidSetFromV2(mirrorErr))
            return InitError(strprintf("Block Index V2 legacy mirror reconciliation failed: %s", mirrorErr.c_str()));
    }



    // as LoadBlockIndex can take several minutes, it's possible the user
    // requested to kill bitcoin-qt during the last operation. If so, exit.
    // As the program has not fully started yet, Shutdown() is possibly overkill.
    if (fRequestShutdown)
    {
        printf("Shutdown requested. Exiting.\n");
        cleanExit = true;
        return false;
    };
    printf(" block index %15" PRId64"ms\n", GetTimeMillis() - nStart);
    StartupTrace("blockindex_loaded_total");

    // ---- Phase A.7: optional read-only Block Index V2 shadow open ----
    // Runs only after the authoritative legacy block index is loaded (so legacy
    // tip/height/hash lookups are available). SHADOW ONLY — never influences
    // chain selection/validation/consensus. Non-strict by default.
    {
        const BlockIndexV2ShadowState& v2 = TryOpenBlockIndexV2Shadow();
        // In strict mode (-blockindexv2shadowstrict=1), a failed/absent-but-required
        // shadow fails startup. Default (non-strict) never fails legacy startup.
        const bool shadowRequired = GetBoolArg("-blockindexv2shadowstrict", false);
        if (shadowRequired && !v2.enabled)
            return InitError(_("Block Index V2 shadow required (-blockindexv2shadowstrict) but not configured"));
        if (shadowRequired &&
            !(v2.structuralValidationOk &&
              (v2.compatibility == BLOCK_INDEX_SHADOW_COMPAT_EXACT ||
               v2.compatibility == BLOCK_INDEX_SHADOW_COMPAT_ANCESTOR) &&
              v2.sampleMismatches == 0))
            return InitError(_("Block Index V2 shadow failed structural/compatibility validation (strict mode)"));
    }

    nStart2 = GetTimeMillis();   // diagnostics: nStart2 was never assigned (printed garbage)
    printf("Loaded Name DB %15" PRId64"ms\n", GetTimeMillis() - nStart2);
    StartupTrace("blockindex_shadow_open");


    if (GetBoolArg("-printblockindex") || GetBoolArg("-printblocktree"))
    {
        // core (defect): PrintBlockTree() asserts cs_main.
        LOCK(cs_main);
        PrintBlockTree();
        cleanExit = true;
        return false;
    };

    if (mapArgs.count("-printblock"))
    {
        string strMatch = mapArgs["-printblock"];
        int nFound = 0;
        for (map<uint256, CBlockIndex*>::iterator mi = mapBlockIndex.begin(); mi != mapBlockIndex.end(); ++mi)
        {
            uint256 hash = (*mi).first;
            if (strncmp(hash.ToString().c_str(), strMatch.c_str(), strMatch.size()) == 0)
            {
                CBlockIndex* pindex = (*mi).second;
                CBlock block;
                block.ReadFromDisk(pindex);
                block.BuildMerkleTree();
                block.print();
                printf("\n");
                nFound++;
            };
        };
        if (nFound == 0)
            printf("No blocks matching %s were found\n", strMatch.c_str());
        cleanExit = true;
        return false;
    };

    // ********************************************************* Step 8: load wallet

    if (fDisableWallet)
    {
        printf("Wallet disabled (-disablewallet): skipping wallet load; wallet.dat is not created, opened or modified\n");
        StartupTrace("wallet_disabled");
        if (!collateralnodeConfig.getEntries().empty())
            return InitError(_("-disablewallet cannot run collateralnode features configured in collateralnode.conf"));
    }
    else
    {
    // S2.0 BI-V2 authoritative startup: the block-index startup (Step 7) is
    if (GetBoolArg("-zapwallettxes", false)) {
        uiInterface.InitMessage(_("Zapping all transactions from INN wallet..."));

        pwalletMain = new CWallet("wallet.dat");
        DBErrors nZapWalletRet = pwalletMain->ZapWalletTx();
        if (nZapWalletRet != DB_LOAD_OK) {
            uiInterface.InitMessage(_("Error loading wallet.dat: INN Wallet corrupted"));
            return false;
        }

        delete pwalletMain;
        pwalletMain = NULL;
    }

    uiInterface.InitMessage(_("Loading your Innova wallet..."));
    printf("Loading your Innova wallet...\n");
    StartupTrace("wallet_begin");
    nStart = GetTimeMillis();
    bool fFirstRun = true;
    pwalletMain = new CWallet(strWalletFileName);
    DBErrors nLoadWalletRet = pwalletMain->LoadWallet(fFirstRun);
    if (nLoadWalletRet != DB_LOAD_OK)
    {
        if (nLoadWalletRet == DB_CORRUPT)
            strErrors << _("Error loading wallet.dat: Wallet corrupted") << "\n";
        else
        if (nLoadWalletRet == DB_NONCRITICAL_ERROR)
        {
            string msg(_("Warning: error reading wallet.dat! All keys read correctly, but transaction data"
                         " or address book entries might be missing or incorrect."));
            uiInterface.ThreadSafeMessageBox(msg, _("Innova"), CClientUIInterface::OK | CClientUIInterface::ICON_EXCLAMATION | CClientUIInterface::MODAL);
        }
        else
        if (nLoadWalletRet == DB_TOO_NEW)
            strErrors << _("Error loading wallet.dat: Wallet requires newer version of Innova") << "\n";
        else
        if (nLoadWalletRet == DB_NEED_REWRITE)
        {
            strErrors << _("Wallet needed to be rewritten: restart Innova to complete") << "\n";
            printf("%s", strErrors.str().c_str());
            return InitError(strErrors.str());
        }
        else
        {
            strErrors << _("Error loading wallet.dat") << "\n";
        };
    };

    if (GetBoolArg("-upgradewallet", fFirstRun))
    {
        int nMaxVersion = GetArg("-upgradewallet", 0);
        if (nMaxVersion == 0) // the -upgradewallet without argument case
        {
            printf("Performing wallet upgrade to %i\n", FEATURE_LATEST);
            nMaxVersion = CLIENT_VERSION;
            pwalletMain->SetMinVersion(FEATURE_LATEST); // permanently upgrade the wallet immediately
        } else
        {
            printf("Allowing wallet upgrade up to %i\n", nMaxVersion);
        };

        if (nMaxVersion < pwalletMain->GetVersion())
            strErrors << _("Cannot downgrade wallet") << "\n";
        pwalletMain->SetMaxVersion(nMaxVersion);
    };

    if (fFirstRun)
    {
        // Create new keyUser and set as default key
        RandAddSeedPerfmon();

        CPubKey newDefaultKey;
        if (pwalletMain->GetKeyFromPool(newDefaultKey, false))
        {
            pwalletMain->SetDefaultKey(newDefaultKey);
            if (!pwalletMain->SetAddressBookName(pwalletMain->vchDefaultKey.GetID(), ""))
                strErrors << _("Cannot write default address") << "\n";
        };
    };

    printf("%s", strErrors.str().c_str());
    printf("Innova Wallet %15" PRId64"ms\n", GetTimeMillis() - nStart);
    StartupTrace("wallet_loaded");

    RegisterWallet(pwalletMain);

    CBlockIndex *pindexRescan = pindexBest;
    int32_t nRescanFromHeight = pindexRescan ? pindexRescan->nHeight : -1;
    if (GetBoolArg("-rescan"))
    {
        pindexRescan = pindexGenesisBlock;
        nRescanFromHeight = 0;
    } else
    {
        CWalletDB walletdb(strWalletFileName);
        CBlockLocator locator;
        if (walletdb.ReadBestBlock(locator))
        {
            pindexRescan = locator.GetBlockIndex();
            nRescanFromHeight = pindexRescan ? pindexRescan->nHeight : -1;
            if (g_fAuthoritativeStartup)
            {
                // The legacy walk above cannot see the authoritative chain: it
                // looks locator hashes up in mapBlockIndex, which is EMPTY under
                // BY_VALUE_AUTHORITATIVE startup, so it returns genesis and the
                // wallet rescanned the whole chain on EVERY boot. Resolve the
                // same locator by value (same "first hash on the active chain"
                // rule). On failure keep the legacy (genesis) start height:
                // fail-safe, never a silently skipped rescan.
                int32_t nByValueHeight = -1;
                if (AuthoritativeResolveLocatorHeight(locator, &nByValueHeight) &&
                    nByValueHeight >= 0)
                    nRescanFromHeight = nByValueHeight;
            }
        }
    };

    if (pindexBest && nRescanFromHeight >= 0 && pindexBest->nHeight > nRescanFromHeight)
    {
        uiInterface.InitMessage(_("Rescanning..."));
        printf("Rescanning last %i blocks (from block %i)...\n", pindexBest->nHeight - nRescanFromHeight, nRescanFromHeight);
        nStart = GetTimeMillis();
        StartupTrace("rescan_begin");
        {
            // S2-c: the ONLY wallet rescan path is by value on the selected
            // authoritative V2 generation (single safe opener; no legacy pointer walk).
            BlockIndexActiveChainReader scanReader;
            std::string scanErr;
            if (!OpenWalletRescanReader(&scanReader, &scanErr))
                return InitError(strprintf("Block Index V2 wallet rescan reader open failed: %s", scanErr.c_str()));
            // -rescanfull: explicit full-historical scan. The wallet birthday
            // (nTimeFirstKey) early-continue is CORRECT for a wallet that has been
            // live, but it defeats recovery of keys imported with a later
            // nCreateTime (importprivkey stamps "now"), and it silently drops
            // coins that predate the birthday. Recovery therefore needs an
            // explicit, opt-in full scan rather than a different default.
            const bool fIgnoreBirthday = GetBoolArg("-rescanfull", false);
            if (fIgnoreBirthday)
                printf("Wallet rescan: -rescanfull requested -- birthday early-continue disabled\n");
            bool rescanComplete = false;
            int32_t nBlocksScanned = 0;
            pwalletMain->ScanForWalletTransactionsByValue(scanReader, fIgnoreBirthday ? 0 : nRescanFromHeight,
                                                          true, fIgnoreBirthday, &rescanComplete, &nBlocksScanned);
            if (!rescanComplete && fIgnoreBirthday)
                return InitError(_("Wallet full rescan (-rescanfull) was INCOMPLETE: at least one block "
                                   "could not be read; refusing to report a completed recovery"));
            // A "completed" recovery that read ZERO blocks is not a recovery: it is the
            // silent no-op that previously looked like success. Fail closed instead.
            if (fIgnoreBirthday && nBlocksScanned == 0)
                return InitError(_("Wallet full rescan (-rescanfull) read ZERO blocks: refusing to report "
                                   "a completed recovery"));
            printf(" rescan (authoritative) %15" PRId64"ms complete=%d\n",
                   GetTimeMillis() - nStart, rescanComplete ? 1 : 0);
        }
        StartupTrace("rescan_done");
    };

    // R4 — AUTHORITY_READY consumer gate: 'wallet_reaccept' must not cross before the barrier.
    {
        std::string authorityGateErr;
        if (!AuthorityReadyConsumerEnter("wallet_reaccept", &authorityGateErr))
            return InitError(authorityGateErr);
    }
    // Add wallet transactions that aren't already in a block to mapTransactions
    pwalletMain->ReacceptWalletTransactions();
    StartupTrace("wallet_reaccept_done");

    if (fHybridSPV)
    {
        uiInterface.InitMessage(_("Loading SPV UTXO cache..."));
        if (!pwalletMain->LoadSPVUtxoCache())
        {
            uiInterface.InitMessage(_("Building SPV UTXO cache..."));
            pwalletMain->PopulateSPVUtxosFromWallet();
        }
    }
    } // !fDisableWallet

    // Init Bloom Filters
    //pwalletMain->InitBloomFilter();

    // ********************************************************* Step 9: import blocks

    // R4 — AUTHORITY_READY consumer gate: 'loadblock_import' must not cross before the barrier.
    {
        std::string authorityGateErr;
        if (!AuthorityReadyConsumerEnter("loadblock_import", &authorityGateErr))
            return InitError(authorityGateErr);
    }
    if (mapArgs.count("-loadblock"))
    {
        // TX-LOC must be open BEFORE the replay starts.  FetchInputs() resolves
        // every non-coinbase input through s16_V2ReadTxIndex(), and that returns
        // false while the locator is closed -- the import then dies at the first
        // block that spends a prior output (observed at height 94 on a fresh
        // datadir), which makes bootstrapping a new node from bootstrap.dat
        // impossible.  The locator is a derived index: a fresh directory is
        // created here and fed per block by ConnectBlock during the replay.
        if (!txloc::g_txloc.opened())
        {
            txloc::ChainError txlocErr; bool txlocCreated = false;
            const fs::path txlocDir = GetDataDir() / "chainstate" / "txloc";
            if (!txloc::g_txloc.openDir(txlocDir.string(), &txlocCreated, &txlocErr))
                return InitError(strprintf("TX-LOC V2 location index open failed before -loadblock import at %s: %s (fail-closed, no legacy txindex fallback)",
                                           txlocDir.string(), txlocErr.str()));
            printf("TX-LOC: %s location index at %s before -loadblock import (%llu merged records)\n",
                   txlocCreated ? "created new" : "reopened",
                   txlocDir.string().c_str(),
                   (unsigned long long)txloc::g_txloc.count());
            fflush(stdout);
        }
        uiInterface.InitMessage(_("Importing blockchain data file."));

        // S1.7 — off-by-default Store3A mirror during -loadblock replay. When
        // -s16store3a=<dir> is given, arm the guarded ConnectBlock hook against a
        // fresh CommitStore3A at that directory so every replayed block's real
        // coin transitions are observed and published (fail-closed on mismatch).
        // Absent the flag, behavior is byte-for-byte the stock -loadblock path.
        s16::ChainObserveState* armed = NULL;
        cs::store3a::CommitStore3A s3aStore;
        std::string s3aDir = GetArg("-s16store3a", "");
        if (s3aDir.empty())
        {
            // A bootstrap replay must build exactly the state a normal P2P IBD
            // builds.  The authoritative Store3A lives at <datadir>/chainstate,
            // so default the replay mirror there; without it the import produces
            // a block index and TX-LOC but an EMPTY chainstate, and the next
            // startup refuses to run ("fresh/empty Store3A opened but the loaded
            // best chain is not the genesis block").
            s3aDir = (GetDataDir() / "chainstate").string();
        }
        bool s3aOk = false;
        if (!s3aDir.empty())
        {
            cs::ChainError s3aErr;
            s3aOk = s3aStore.open(s3aDir, &s3aErr);
            if (!s3aOk)
                return InitError(strprintf("Store3A mirror open failed at %s: %s", s3aDir, s3aErr.str()));
            s16::g_chainObserve.store = &s3aStore;
            s16::g_chainObserve.enabled = true;
            s16::g_chainObserve.checkAuthority = true;
            // S2.1: the replayed store IS the node's authoritative chainstate (it is opened at the
            // path the node itself uses), so arm it as authoritative (hardFail) exactly like the
            // normal startup does. Without this the V2 kernel/input paths keep their legacy gate
            // OFF, and the FIRST proof-of-stake block dies in CheckProofOfStake with
            // "read txPrev failed" because the coinstake source is only resolvable through
            // Store3A + BI-V2. A gate failure now refuses the block instead of silently building
            // a store the node will later reject.
            s16::g_chainObserve.hardFail = true;
            // S2.1: publish the replay in batches (one durability barrier per N blocks) instead of
            // one per block. 1 disables batching; the default is tuned for bulk replay.
            {
                int nb = (int)GetArg("-s16store3abatch", 1000);
                s16::g_chainObserve.batchSize = (size_t)(nb > 0 ? nb : 1);
                int64_t tipBatch = 1;
                if (mapArgs.count("-tipcommitbatch"))
                    ParseInt64(mapArgs["-tipcommitbatch"], &tipBatch);
                if (!IsTipBatchCompatibleWithStoreBarrier(tipBatch, nb))
                    return InitError(strprintf("unsafe batching: -tipcommitbatch=%d is coarser than the "
                                               "Store3A durability barrier (-s16store3abatch=%d); the store "
                                               "would run ahead of the block index and a crash would leave a "
                                               "state the startup reconcile refuses (fail closed)",
                                               (int)tipBatch, nb));
            }
            armed = &s16::g_chainObserve;
            printf("store3a replay publication armed at %s (batch=%llu)\n", s3aDir.c_str(),
                   (unsigned long long)s16::g_chainObserve.batchSize);
        }

        // Batched durability for the replay: see SetBulkImportMode().  A final
        // sync after the loop still guarantees that everything replayed is on
        // disk before the node starts serving.
        SetBulkImportMode(true);
        for (string strFile : mapMultiArgs["-loadblock"])
        {
            FILE *file = fopen(strFile.c_str(), "rb");
            if (file)
                LoadExternalBlockFile(file);
        }
        SetBulkImportMode(false);
        {
            // core durability order: this one-shot import path ends with exit(0)
            // and NEVER reaches Shutdown(), so the residual mutable-tip window must
            // be published HERE -- before the Store3A trailing batch, exactly like
            // the shutdown path. Without it a -tipcommitbatch>1 import left tip.meta
            // at the last batch boundary while the store/legacy chain sat at the
            // real tip (observed: index 50 000 vs store 50 487), i.e. a store AHEAD
            // of the block index that the next startup reconcile refuses.
            if (!FlushAuthoritativeTipWindowAtShutdown())
                return InitError("authoritative tip window flush after -loadblock failed "
                                 "(durability; the import is NOT complete)");
            // S2.1: flush the trailing store batch before anything else claims the import is done.
            if (armed && !armed->pending.empty())
            {
                if (!armed->FlushPending())
                    return InitError(strprintf("Store3A batch flush after -loadblock failed: %s", armed->lastOpError.c_str()));
                printf("S2.1 replay: final store batch flushed (flushes=%llu blocks=%llu tipHeight=%d)\n",
                       (unsigned long long)armed->batchFlushes, (unsigned long long)armed->batchBlocks,
                       (int)armed->lastFlushedHeight);
            }
            if (armed)
                printf("S2.1 profile: delta-apply=%.1fs barriers=%.1fs over %llu block(s)\n",
                       (double)armed->store->applyNanos()/1e9, (double)armed->store->commitNanos()/1e9,
                       (unsigned long long)armed->published);
            // Force the durability points once more now that batching is off.
            FileCommit(stdout);
            if (txloc::g_txloc.opened())
            {
                txloc::ChainError endErr;
                if (!txloc::g_txloc.sync(&endErr))
                    return InitError(strprintf("TX-LOC final sync after -loadblock import failed: %s", endErr.str()));
            }
        }

        if (armed)
        {
            unsigned long long keys = 0;
            {
                std::vector<cs::store3a::LeafEntry> lents; cs::ChainError ceCnt;
                if (const_cast<cs::store3a::BTree&>(s3aStore.tree()).collectAll(&lents, &ceCnt)) keys = lents.size();
            }
            printf("S1.7 [store3a] blocks=%llu published=%llu fails=%llu mismatch=%llu lastHeight=%d lastOpErr=%s storeKeys=%llu needsRecovery=%d lastMismatch=%s\n",
                   (unsigned long long)armed->blocks, (unsigned long long)armed->published,
                   (unsigned long long)armed->fails, (unsigned long long)armed->mismatch,
                   (int)armed->lastHeight, armed->lastOpError.c_str(), keys,
                   (int)(armed->needsRecovery ? 1 : 0), armed->lastAuthorityMismatch.c_str());
            if (getenv("INNOVA_WINSTAT") != NULL)
            {
                BlockIndexAuthoritativeLive* lv = GetAuthoritativeLiveAuthority();
                if (lv && lv->IsOpen() && lv->TipAuthority())
                    lv->TipAuthority()->DumpWindowStats();
            }
            armed->enabled = false;
            s3aStore.close();
        }
        exit(0);
    }

    // R4 — AUTHORITY_READY consumer gate: 'bootstrap_dat_import' must not cross before the barrier.
    {
        std::string authorityGateErr;
        if (!AuthorityReadyConsumerEnter("bootstrap_dat_import", &authorityGateErr))
            return InitError(authorityGateErr);
    }
    fs::path pathBootstrap = GetDataDir() / "bootstrap.dat";
    if (fs::exists(pathBootstrap)) {
        uiInterface.InitMessage(_("Importing bootstrap blockchain data file."));

        FILE *file = fopen(pathBootstrap.string().c_str(), "rb");
        if (file) {
            fs::path pathBootstrapOld = GetDataDir() / "bootstrap.dat.old";
            LoadExternalBlockFile(file);
            RenameOver(pathBootstrap, pathBootstrapOld);
        }
    }

    // S1.9 — V2 AUTHORITATIVE chainstate: arm the Store3A ConsumeBlock hook at NORMAL
    // (non -loadblock) startup. Given -s16openstore=<dir> pointing at a PREBUILT Store3A
    // (e.g. the S1.8 direct-converter output, tip 8170668), OPEN it and VERIFY its persisted
    // tip (height+hash) exactly matches the loaded best chain at that height. Any mismatch =>
    // InitError (FAIL-CLOSED): never silently continue on a divergent state. On match, arm the
    // contract so every subsequently connected block (IBD catch-up & live sync) is published to
    // Store3A through the strict two-sided authority gate (observeDelta + authoritySpendDiff).
    // If the gate ever fails the store goes NEEDS_RECOVERY and no further delta is published.
    // Store lives for the process lifetime (heap-owned).
    {
        StartupTrace("store3a_begin");
        static std::unique_ptr<cs::store3a::CommitStore3A> g_s3aAuthoritative;
        std::string s3aDir = GetArg("-s16openstore", "");
        if (s3aDir.empty() && v2NativeStoreStartup)
        {
            // Approved datadir contract: Store3A lives at <datadir>/chainstate and
            // is auto-created; no external store path is mandatory for native V2.
            // Without this default a flag-less native run left V2 with NO UTXO
            // store at all, which is why the legacy txleveldb was created/used.
            s3aDir = (GetDataDir() / "chainstate").string();
            printf("Store3A V2 authoritative: -s16openstore not given; using native datadir contract path %s\n",
                   s3aDir.c_str());
        }
        if (!s3aDir.empty())
        {
            cs::ChainError be;
            g_s3aAuthoritative.reset(new cs::store3a::CommitStore3A());
            if (!g_s3aAuthoritative->open(s3aDir, &be))
                return InitError(strprintf("Store3A V2 authoritative open failed at %s: %s", s3aDir.c_str(), be.str().c_str()));
            StartupTrace("store3a_open_ok");
            if (pindexBest == NULL)
                return InitError("Store3A V2 authoritative: no best chain loaded");
            int32_t stH = g_s3aAuthoritative->tipHeight();
            // S2.1: a crash in the middle of a store batch leaves the store BEHIND the chain, and a
            // chain that lost its tail leaves it AHEAD. Both are reconciled here, deterministically,
            // BEFORE the fail-closed tip comparison below: replay forward (already-validated blocks)
            // or unwind back with the undo log. A run that stopped cleanly does nothing.
            // An EMPTY store (stH < 0) has nothing to reconcile: it is the fresh-datadir case
            // owned by the P2 EMPTY_DATADIR block below, which fails closed unless the loaded
            // best chain is exactly genesis. Reconciling an empty store instead walks the chain
            // backwards to a height it does not have ("cannot read block at h=0").
            // core S5: an EMPTY store (stH < 0) paired with a NON-genesis chain is recoverable
            // by replay from height 1 (see ReconcileStore3AToChain case B); a genesis-only chain
            // keeps the P2 empty-datadir path below unchanged. Before this, the only outcome for
            // such a datadir was "refusing to start on an ambiguous empty store".
            if (pindexBest->nHeight != stH && (stH >= 0 || pindexBest->nHeight > 0))
            {
                std::string rerr;
                printf("S2.1 store reconcile: store h=%d, chain h=%d -- reconciling before startup checks\n",
                       (int)stH, (int)pindexBest->nHeight);
                fflush(stdout);
                if (!s16::ReconcileStore3AToChain(g_s3aAuthoritative.get(), &rerr))
                    return InitError(strprintf("Store3A V2 authoritative: reconcile to the chain tip FAILED: %s", rerr.c_str()));
                stH = g_s3aAuthoritative->tipHeight();
            }
            // ------------------------------------------------------------------
            // P2 EMPTY_DATADIR: a fresh, EMPTY Store3A (tipHeight < 0) paired with a
            // genesis-only best chain is the clean genesis->tip IBD start. There is
            // deliberately nothing yet in the store to agree with: genesis itself is
            // never "connected" to the UTXO store (its outputs are the initial supply,
            // spent only by later blocks the feed will publish). The authoritative
            // start is therefore confirmed by (a) the loaded best chain being EXACTLY
            // genesis (height 0) and (b) Block Index V2 resolving genesis at height 0.
            // Store3A/TX-LOC/undo/BL-V2 are then all formed from blocks during IBD.
            // Fail-closed if the store is empty but the chain is NOT at genesis: an
            // empty store cannot silently adopt an already-nonempty chain.
            // ------------------------------------------------------------------
            if (stH < 0)
            {
                if (pindexGenesisBlock == NULL || pindexBest->nHeight != 0 ||
                    pindexBest->GetBlockHash() != pindexGenesisBlock->GetBlockHash())
                    return InitError("Store3A V2 authoritative FAIL-CLOSED: fresh/empty Store3A opened but the loaded best chain is not the genesis block (h=0). Refusing to start on an ambiguous empty store.\n");
                {
                    const BlockIndexV2Reader* biReader = GetAuthoritativeNavigatorReader();
                    if (!biReader || !biReader->IsOpen())
                        return InitError("Store3A V2 authoritative FAIL-CLOSED: authoritative Block Index V2 reader is not open (block index must come from BI-V2 in V2 store mode; legacy fallback is prohibited)");
                    BlockIndexSnapshot gSnap; std::string gErr;
                    const AuthoritativeBlockResolutionResult gRes =
                        AuthoritativeGetActiveSnapshotByHeightR(0, &gSnap, &gErr);
                    if (gRes != AUTHORITATIVE_BLOCK_FOUND || !gSnap.found || gSnap.height != 0 ||
                        gSnap.hash != pindexGenesisBlock->GetBlockHash())
                        return InitError("Store3A V2 authoritative FAIL-CLOSED: fresh empty store requires Block Index V2 to resolve the genesis block at height 0. BI-V2 must provide genesis in V2 store mode; no legacy fallback.");
                    printf("Store3A V2 authoritative: FRESH EMPTY STORE at genesis (P2 empty-datadir IBD). BI-V2 genesis resolved (h=0 %s); Store3A/TX-LOC/undo formed from blocks during IBD.\n",
                           gSnap.hash.GetHex().c_str());
                    fflush(stdout);
                }
            }
            else
            {
            CBlockIndex* tipAt = pindexBest->GetAncestor(stH);
            if (tipAt == NULL)
                return InitError(strprintf("Store3A V2 authoritative: tipHeight=%d absent from loaded best chain", (int)stH));
            uint256 stHash; memcpy(stHash.begin(), g_s3aAuthoritative->tipHash().data(), 32);
            uint256 chHash = tipAt->GetBlockHash();
            if (stHash != chHash)
                return InitError(strprintf("Store3A V2 authoritative FAIL-CLOSED: tip hash mismatch at h=%d (store=%s chain=%s). Refusing to switch chain state.",
                                           (int)stH, stHash.GetHex(), chHash.GetHex()));

            // ------------------------------------------------------------------
            // S2.0 BI-V2 AUTHORITATIVE STARTUP: verify the Block Index V2 active
            // tip BY VALUE equals the Store3A tip AND equals the expected seed tip.
            // The block index on the V2 store path must come exclusively from BI-V2;
            // the three-way agreement (BI-V2 == Store3A == expected seed) is the
            // fail-closed authoritative-startup gate. On ANY mismatch we InitError —
            // never fall through to legacy and never continue on divergent state.
            // ------------------------------------------------------------------
            {
                const BlockIndexV2Reader* biReader = GetAuthoritativeNavigatorReader();
                BlockIndexSnapshot biSnap;
                std::string biErr;
                int32_t biTipHeight = -1;
                uint256 biTipHash = uint256(0);
                if (!biReader || !biReader->IsOpen())
                    return InitError("Store3A V2 authoritative FAIL-CLOSED: authoritative Block Index V2 reader is not open (block index must come from BI-V2 in V2 store mode; legacy fallback is prohibited)");
                // S2.0-S1.7G: resolve the active-chain tip BY VALUE against the FULL
                // authoritative domain (immutable base generation FIRST, then the
                // retained authoritative live tail), not just the base generation.
                // On a node that has already promoted past the written seed (live tail
                // retained in blockindex_tip, store tip == live tip, e.g. height 8170898),
                // the base-generation-ONLY reader returns NOT_FOUND for stH above its
                // committedTipHeight (8170668) and wrongly fails the restart gate. Using
                // the same composite base-then-live-tail resolver as the kernel coinstake
                // path serves every height within [baseGenTip, liveTip] and still FAILS
                // CLOSED on a genuine miss (NOT_FOUND / NOT_ACTIVE / AUTHORITY_FAILURE).
                const AuthoritativeBlockResolutionResult biRes =
                    AuthoritativeGetActiveSnapshotByHeightR((int)stH, &biSnap, &biErr);
                if (biRes != AUTHORITATIVE_BLOCK_FOUND)
                    return InitError(strprintf(
                        "Store3A V2 authoritative FAIL-CLOSED: Block Index V2 cannot resolve the active block at height %d (resolution=%d %s). BI-V2 must agree with Store3A; no legacy fallback.",
                        (int)stH, (int)biRes, biErr.c_str()));
                if (!biSnap.found || biSnap.height != stH)
                    return InitError("Store3A V2 authoritative FAIL-CLOSED: Block Index V2 active tip height/record mismatch.");
                biTipHeight = biSnap.height;
                biTipHash = biSnap.hash;
                // Expected seed tip constant (the written seed snapshot boundary).
                // S2.0-S5-SEEDGATE: the former hard-coded trusted-seed gate
                // (kExpectedSeedHeight = 8170668 / kExpectedSeedHash) made normal startup
                // AND restart/resume impossible for every store whose tip is below that
                // fixed height -- i.e. for EVERY store on a native V2 genesis->tip IBD,
                // which is the supported sync mode. It is replaced by a chain-independent
                // GENESIS anchor of equal strength: the authoritative domain must resolve
                // the ACTIVE block at height 0 to the genesis block the loaded best chain
                // starts from. That proves the stored chain is rooted in genesis (not a
                // divergent fork) at ANY correctly persisted height and applies the exact
                // same rule at every height -- no special case for heights below the old
                // constant. The fail-closed contract is unchanged: an unresolvable or
                // mismatching genesis is still InitError. No integrity or consistency
                // check is weakened: the Store3A-tip vs loaded-chain hash agreement above
                // and the BI-V2-tip == Store3A-tip agreement below are both unchanged.
                {
                    if (pindexGenesisBlock == NULL)
                        return InitError("Store3A V2 authoritative FAIL-CLOSED: genesis block is not loaded; the stored chain cannot be anchored.");
                    BlockIndexSnapshot genesisSnap;
                    std::string genesisErr;
                    const AuthoritativeBlockResolutionResult genesisRes =
                        AuthoritativeGetActiveSnapshotByHeightR(0, &genesisSnap, &genesisErr);
                    if (genesisRes != AUTHORITATIVE_BLOCK_FOUND || !genesisSnap.found ||
                        genesisSnap.height != 0 || genesisSnap.hash != pindexGenesisBlock->GetBlockHash())
                        return InitError(strprintf("Store3A V2 authoritative FAIL-CLOSED: authoritative chain does not descend from genesis (resolution=%d, got=%s, expected=%s). Block index authority diverged.",
                                         (int)genesisRes,
                                         genesisSnap.found ? genesisSnap.hash.GetHex().c_str() : "<not-found>",
                                         pindexGenesisBlock->GetBlockHash().GetHex().c_str()));
                }
                if (biTipHeight != stH || biTipHash != stHash)
                    return InitError(strprintf("Store3A V2 authoritative FAIL-CLOSED: BI-V2 tip hash %s != Store3A tip hash %s at height %d. BI-V2 and Store3A must agree.",
                                               biTipHash.GetHex().c_str(), stHash.GetHex().c_str(), (int)stH));
                printf("S2.0 BI-V2 authoritative startup VERIFIED: BI-V2 tip (h=%d %s) == Store3A tip (h=%d %s), chain rooted at genesis\n",
                       (int)biTipHeight, biTipHash.GetHex().c_str(), (int)stH, stHash.GetHex().c_str());
                fflush(stdout);
            }
            }   // else: non-empty (seeded/promoted) Store3A verification
            s16::g_chainObserve.store = g_s3aAuthoritative.get();
            s16::g_chainObserve.enabled = true;
            s16::g_chainObserve.checkAuthority = true;
            s16::g_chainObserve.hardFail = true;   // authoritative: gate failure REFUSES the block
            // S2.1: batch the durability barriers. The batch is all-or-nothing per boundary and a
            // crash is repaired by ReconcileStore3AToChain on the next start, so this is safe for
            // both P2P IBD and -loadblock replay. -s16store3abatch=1 restores per-block publication.
            {
                int nb = (int)GetArg("-s16store3abatch", 1000);
                s16::g_chainObserve.batchSize = (size_t)(nb > 0 ? nb : 1);
                int64_t tipBatch = 1;
                if (mapArgs.count("-tipcommitbatch"))
                    ParseInt64(mapArgs["-tipcommitbatch"], &tipBatch);
                int nc = (int)GetArg("-s16store3abatchchunk", 0);
                s16::g_chainObserve.batchChunk = (size_t)(nc > 0 ? nc : 0);
                // The durability barrier that actually bounds the store is the
                // SMALLER of the batch and its chunk, so the tip/barrier safety
                // gate must judge THAT, not the nominal batch size.
                const int64_t effectiveBarrier = (int64_t)(
                    s16::g_chainObserve.batchChunk && s16::g_chainObserve.batchChunk < s16::g_chainObserve.batchSize
                        ? s16::g_chainObserve.batchChunk : s16::g_chainObserve.batchSize);
                if (!IsTipBatchCompatibleWithStoreBarrier(tipBatch, effectiveBarrier))
                    return InitError(strprintf("unsafe batching: -tipcommitbatch=%d is coarser than the "
                                               "Store3A durability barrier (batch=%llu chunk=%llu -> %d); the store "
                                               "would run ahead of the block index and a crash would leave a "
                                               "state the startup reconcile refuses (fail closed)",
                                               (int)tipBatch,
                                               (unsigned long long)s16::g_chainObserve.batchSize,
                                               (unsigned long long)s16::g_chainObserve.batchChunk,
                                               (int)effectiveBarrier));
                printf("S2.1 Store3A publication batching: %llu block(s) per batch, %d block(s) per durability barrier\n",
                       (unsigned long long)s16::g_chainObserve.batchSize, (int)effectiveBarrier);
                fflush(stdout);
            }
            // V2-Item1: open the historical TX-LOC location index under the approved
            // datadir contract (GetDataDir()/chainstate/txloc, auto-created). Built
            // incrementally during IBD (per-block feed in ConnectBlock) + on restart by
            // WAL replay; serves GetTransaction/getrawtransaction/gettransaction. This is
            // a derived location index (txid -> blk*.dat position), NOT a consensus
            // authority (Store3A owns UTXO, BI-V2 owns the block index). Fail-closed on
            // a present-but-inconsistent index; a fresh dir is produced automatically.
            if (!txloc::g_txloc.opened())
            {
                txloc::ChainError txe; bool txa = false;
                fs::path txlocDir = GetDataDir() / "chainstate" / "txloc";
                if (!txloc::g_txloc.openDir(txlocDir.string(), &txa, &txe))
                    return InitError(strprintf("TX-LOC V2 location index open failed at %s: %s (fail-closed, no legacy txindex fallback)", txlocDir.string(), txe.str()));
                printf("TX-LOC: %s location index at %s (%llu merged records, %llu pending recent)\n",
                       txa ? "created new" : "reopened",
                       txlocDir.string().c_str(),
                       (unsigned long long)txloc::g_txloc.count(),
                       (unsigned long long)txloc::g_txloc.memCount());
                fflush(stdout);
                StartupTrace("txloc_open_done");
            }
            printf("S1.9 Store3A V2 authoritative armed at %s tip=%d matches chain; new blocks will be published to Store3A (fail-closed on gate error)\n",
                   s3aDir.c_str(), (int)stH);
        }
    }

    // ---- A.10.1q: BY_VALUE_AUTHORITATIVE HReg startup rebuild ----
    // ORDER (2026-11-09): this MUST run after the Store3A/TX-LOC arm below. The
    // rebuild resolves prev-tx through the V2 store; running it during the block
    // index load failed closed on regtest ("store/TX-LOC not armed") and aborted
    // startup. Mainnet is unaffected only because HReg recognition is inert there.
    // Route HReg through the by-value active-chain path (ca7c7e1) against the
    // SAME selected generation as bootstrap+navigator. Fail-closed; never falls
    // back to the legacy pointer rebuild. Legacy modes unchanged.
    if (g_fAuthoritativeStartup)
    {
        const std::string root = AuthoritativeRootPath();
        const uint64_t gen = AuthoritativeGeneration();
        if (root.empty() || gen == 0)
            return InitError(_("Block Index V2 authoritative startup: missing generation context for HReg"));
        std::string hregErr;
        BlockIndexActiveChainReader hregReader;
        std::string genDir = BlockIndexGenerationManager::GenerationPath(root, gen);
        if (!hregReader.Open(genDir, gen, &hregErr))
            return InitError(strprintf("Block Index V2 authoritative HReg reader open failed: %s", hregErr.c_str()));
        if (!hreg::RebuildHRegStateFromActiveChainByValue(hregReader, 0, -1, hregErr))
            return InitError(strprintf("Block Index V2 authoritative HReg rebuild failed: %s", hregErr.c_str()));
        printf(" block index (authoritative) HReg rebuilt by value\n");
        StartupTrace("hreg_rebuilt");
        PrintAuthoritativeResidency("T1_blockindex");
    }

    // ********************************************************* Step 10: load peers

    uiInterface.InitMessage(_("Loading addresses..."));
    printf("Loading addresses...\n");
    nStart = GetTimeMillis();

    {
        CAddrDB adb;
        if (!adb.Read(addrman))
            printf("Invalid or missing peers.dat; recreating\n");
    }

    printf("Loaded %i addresses from peers.dat  %" PRId64"ms\n",
           addrman.size(), GetTimeMillis() - nStart);
    StartupTrace("addrman_loaded");


    // ********************************************************* Step 11: start node

    if (!CheckDiskSpace())
    {
        return InitError(_("Error: not enough disk space to start Innova."));
    }

    if (!strErrors.str().empty())
        return InitError(strErrors.str());

    fCollateralNode = GetBoolArg("-collateralnode", false);
    strCollateralNodePrivKey = GetArg("-collateralnodeprivkey", "");
    if(fCollateralNode) {
        printf("Collateralnode Enabled\n");
        strCollateralNodeAddr = GetArg("-collateralnodeaddr", "");

        printf("Collateralnode address: %s\n", strCollateralNodeAddr.c_str());

        if(!strCollateralNodeAddr.empty()){
            CService addrTest = CService(strCollateralNodeAddr);
            if (!addrTest.IsValid()) {
                return InitError("Invalid -collateralnodeaddr address: " + strCollateralNodeAddr);
            }
        }

        if(strCollateralNodePrivKey.empty()){
            return InitError(_("You must specify a collateralnodeprivkey in the configuration. Please see documentation for help."));
        }

        // Self-contained local collateralnode: explicit exact collateral outpoint.
        // Configured as -collateralnodeoutpoint=<64-hex-txid>-<vout>. While this is
        // set the CN lifecycle selects ONLY this outpoint and never LockCoin/UnlockCoin it.
        std::string strOutpointArg = GetArg("-collateralnodeoutpoint", "");
        if (!strOutpointArg.empty()) {
            std::string err, txid;
            unsigned int vout;
            if (!ParseCollateralNodeOutpoint(strOutpointArg, txid, vout, err))
                return InitError("Invalid -collateralnodeoutpoint: " + err);
            fSelfContainedCollateralNode = true;
            strCollateralNodeOutpointTxid = txid;
            nCollateralNodeOutpointVout = vout;
            printf("Self-contained collateralnode enabled: exact outpoint %s-%u (never locked)\n",
                   txid.c_str(), vout);
        }
    }

    if(!strCollateralNodePrivKey.empty()){
        std::string errorMessage;

        CKey key;
        CPubKey pubkey;

        if(!colLateralSigner.SetKey(strCollateralNodePrivKey, errorMessage, key, pubkey))
        {
            return InitError(_("Invalid collateralnodeprivkey. Please see documenation."));
        }

        activeCollateralnode.pubKeyCollateralnode = pubkey;

    }

    if (pwalletMain) {
        if(GetBoolArg("-cnconflock", true)) {
            LOCK(pwalletMain->cs_wallet);
            printf("Locking Collateralnodes:\n");
            uint256 mnTxHash;
            int outputIndex;
            for (CCollateralnodeConfig::CCollateralnodeEntry mne : collateralnodeConfig.getEntries()) {
                mnTxHash.SetHex(mne.getTxHash());
                outputIndex = boost::lexical_cast<unsigned int>(mne.getOutputIndex());
                COutPoint outpoint = COutPoint(mnTxHash, outputIndex);
                // don't lock non-spendable outpoint (i.e. it's already spent or it's not from this wallet at all)
                if(pwalletMain->IsMine(CTxIn(outpoint)) != ISMINE_SPENDABLE) {
                    printf("  %s %s - IS NOT SPENDABLE, was not locked\n", mne.getTxHash().c_str(), mne.getOutputIndex().c_str());
                    continue;
                }
                pwalletMain->LockCoin(outpoint);
                printf("  %s %s - locked successfully\n", mne.getTxHash().c_str(), mne.getOutputIndex().c_str());
            }
        }
    }

    // Add any collateralnode.conf collateralnodes to the adrenaline nodes (wallet DB; skipped when wallet is disabled)
    if (!fDisableWallet)
    for (CCollateralnodeConfig::CCollateralnodeEntry mne : collateralnodeConfig.getEntries())
    {
        CAdrenalineNodeConfig c(mne.getAlias(), mne.getIp(), mne.getPrivKey(), mne.getTxHash(), mne.getOutputIndex());
        CWalletDB walletdb(strWalletFileName);

        // add it to wallet db if doesn't exist already
        if (!walletdb.ReadAdrenalineNodeConfig(c.sAddress, c))
        {
            if (!walletdb.WriteAdrenalineNodeConfig(c.sAddress, c))
                printf("Could not add collateralnode config %s to adrenaline nodes.", c.sAddress.c_str());
        }
        // add it to adrenaline nodes if it doesn't exist already
        if (!pwalletMain->mapMyAdrenalineNodes.count(c.sAddress))
            pwalletMain->mapMyAdrenalineNodes.insert(make_pair(c.sAddress, c));

        uiInterface.NotifyAdrenalineNodeChanged(c);
    }

    //Threading still needs reworking
    if (!fDisableWallet)
        NewThread(ThreadCheckCollaTeralPool, NULL);
    else
        printf("Collateralnode pool thread disabled (-disablewallet)\n");


    // Candidate tip frontier: in normal production the frontier was built by
    // BlockIndexCandidateStartupBuilder (A.10.1m) from the by-value V2 generation
    // (candidate-leaves.dat). LEGACY_RESIDENT and the historical full-resident
    // scan are RETIRED as a normal production mode (PM1-P0-07b C4); their absence
    // is a hard fail-closed invariant, never a silent fallback.
    if (!g_fAuthoritativeStartup)
        return InitError(_("Block index startup invariant violated: normal production must be Block Index V2 authoritative (LEGACY_RESIDENT retired)"));

    RandAddSeedPerfmon();

    // The legacy address index (-reindexaddr) had no V2 home: TX-LOC indexes
    // transaction LOCATIONS by txid, not addresses. The option is retired with
    // the legacy store; there is no second index path.

    //// debug print
    printf("mapBlockIndex.size() = %" PRIszu"\n",   mapBlockIndex.size());
    printf("nBestHeight = %d\n",            nBestHeight);
    if (pwalletMain) {
        printf("setKeyPool.size() = %" PRIszu"\n",      pwalletMain->setKeyPool.size());
        printf("mapWallet.size() = %" PRIszu"\n",       pwalletMain->mapWallet.size());
        printf("mapAddressBook.size() = %" PRIszu"\n",  pwalletMain->mapAddressBook.size());
    } else {
        printf("Wallet disabled (-disablewallet): setKeyPool/mapWallet/mapAddressBook not present\n");
    }

    if (fDebug)
        printf("Debugging is Enabled.\n");
	else
        printf("Debugging is not enabled.\n");

    // ---- Activation Stage 1: startup-complete residency snapshot (T3) ----
    // PM1-P0-07b (C4): LEGACY_RESIDENT is retired as a normal production mode;
    // startup already failed closed above if authoritative mode was not entered.
    PrintAuthoritativeResidency("T3_startup_complete");

    // ---- Block Index V2 (A.10.2): release authoritative startup allocator arenas ----
    // During BY_VALUE_AUTHORITATIVE startup the bootstrap reads the full 8M-record
    // generation (records/derived/hashindex) and builds the ~2.6M-entry setStakeSeen
    // + HReg + candidate frontier. Those temporaries are freed once startup completes,
    // but glibc retains the arena high-water mark (~3.8 GiB) and does not return it to
    // the OS. One-shot malloc_trim(0) after all large startup temporaries are released
    // returns the free arena pages (measured: 4.05 GiB -> 275 MiB). This is a strictly
    // optional memory hygiene step: failure/no-op is harmless, never required for
    // correctness, and never runs inside the record loops. Consensus/serialization/V2
    // generation contents are untouched. Legacy startup is unaffected.
#if defined(__GLIBC__)
    if (g_fAuthoritativeStartup && malloc_trim(0) == 1)
    {
        // Release succeeded; log under a debug-only note (no production noise).
        if (fDebug)
            printf("BlockIndexV2: released authoritative startup allocator arenas\n");
    }
#endif

    // R4 — AUTHORITY_READY consumer gate: 'service_network_threads' must not cross before the barrier.
    {
        std::string authorityGateErr;
        if (!AuthorityReadyConsumerEnter("service_network_threads", &authorityGateErr))
            return InitError(authorityGateErr);
    }
    if (!NewThread(StartNode, NULL))
        InitError(_("Error: could not start node"));
    StartupTrace("node_thread_started");

    if (fServer)
        NewThread(ThreadRPCServer, NULL);
    StartupTrace("rpc_thread_started");

    // ---- CPU mining autostart: the single config key `gen=N` ----------------
    // Semantics (final operator interface):
    //   gen absent -> autostart disabled
    //   gen=0      -> autostart disabled
    //   gen=N, N>0 -> start CPU mining with N threads after initialization
    // There is no second key: genproclimit is deliberately NOT part of the
    // interface, so a configuration cannot be ambiguous. The value is parsed as
    // a bare integer (no bool interpretation, no partial parses); an invalid
    // value is logged loudly and treated as "disabled" — it never aborts the
    // node and never silently falls back to a different thread count.
    //
    // The controller is started here, after the node, the wallet and the RPC
    // server are fully initialized, so hashing can never begin against an
    // unready tip; the miner's own gates (IBD / no peers / chain stale /
    // collateral) still apply unchanged. The effective thread count is clamped
    // by the SAME rule the RPCs use (available logical CPUs, affinity/cpuset/
    // cgroup aware). Fail-soft by contract: a start failure is logged, never fatal.
    {
        const bool fGenPresent = mapArgs.count("-gen") > 0;
        int nGenThreads = 0;
        std::string strGenError;
        const GenConfigParseResult genCfg =
            ParseGenConfigValue(fGenPresent ? GetArg("-gen", "") : "", fGenPresent,
                                &nGenThreads, &strGenError);
        if (genCfg == GEN_CONFIG_INVALID)
        {
            printf("CPU mining autostart DISABLED: invalid configuration value: %s\n",
                   strGenError.c_str());
        }
        else if (genCfg == GEN_CONFIG_ENABLED)
        {
            const CPUMiningApplyResult mine =
                ApplyCPUMiningRequest(pwalletMain, true, nGenThreads);
            if (!mine.ok)
            {
                printf("CPU mining autostart FAILED (gen=%d): %s\n",
                       nGenThreads, mine.error.c_str());
            }
            else
            {
                if (!mine.warning.empty())
                    printf("CPU mining autostart: %s\n", mine.warning.c_str());
                printf("CPU mining autostart: gen=%d requested=%d effective=%d "
                       "available_cpus=%d -> mining=%d threads=%d\n",
                       nGenThreads, mine.requestedThreads, mine.effectiveThreads,
                       mine.availableCPUs, mine.mining ? 1 : 0, mine.effectiveThreads);
            }
        }
        else if (genCfg == GEN_CONFIG_DISABLED)
        {
            printf("CPU mining autostart: disabled by configuration (gen=0)\n");
        }
        fflush(stdout);
    }

    // Step 11.6: Dandelion++
    if (GetBoolArg("-dandelion", true))
    {
        dandelionState.SetEnabled(true);
        printf("Dandelion++ network privacy enabled\n");
    }
    else
    {
        dandelionState.SetEnabled(false);
        printf("Dandelion++ network privacy disabled\n");
    }

    // ********************************************************* Step 12: finished

    uiInterface.InitMessage(_("Done loading"));
    printf("Done loading\n");
    StartupTrace("done_loading");

    if (!strErrors.str().empty())
        return InitError(strErrors.str());

    fSuccessfullyLoaded = true;

#if !defined(QT_GUI)
    // Loop until process is exit()ed from shutdown() function,
    // called from ThreadRPCServer thread when a "stop" command is received.
    while (1)
        //MilliSleep(5000);
        sleep(5);
#endif

    return true;
}
