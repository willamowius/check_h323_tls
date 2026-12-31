/*
 * check_h323_tls.cxx - A H.323 over TLS monitoring plugin
 *
 * License: GPL
 *
 * (c) Relaxed Communications GmbH, 2021-2026
 *     jan@willamowius.de, https://www.willamowius.com
 *
 */

#include <ptlib.h>
#include "check_h323_tls.h"
#include <ptclib/random.h>

#ifndef H323_H46017
#error("H.460.17 support in H323Plus required");
#endif
#ifndef H323_TLS
#error("TLS support in H323Plus required");
#endif

PCREATE_PROCESS(CheckH323TLSProcess);

void Result(int state, const PString & msg)
{
    static PMutex resultMutex;
    resultMutex.Wait(); // never released: callbacks, watchdog and main thread may all try to report
    cout << (state == STATE_OK ? "OK" : (state == STATE_CRITICAL ? "CRITICAL" : "UNKNOWN")) << " - " << msg << endl;
    _exit(state);
}

void WatchdogThread::Main()
{
    Sleep(PTimeInterval(0, m_seconds));
    Result(STATE_CRITICAL, "Timeout after " + PString(m_seconds) + "s");
}

// strict number parsing: reject empty strings, trailing garbage and out of range values
static bool ParseNumber(const PString & str, unsigned long min, unsigned long max, unsigned long & value)
{
    const char * s = str;
    if (!isdigit((unsigned char)*s))
        return false;
    char * end = NULL;
    errno = 0;
    value = strtoul(s, &end, 10);
    return errno == 0 && *end == '\0' && value >= min && value <= max;
}

CheckH323TLSProcess::CheckH323TLSProcess()
    : PProcess("CheckH323TLS", "check_h323_tls", MAJOR_VERSION, MINOR_VERSION, BUILD_TYPE, BUILD_NUMBER)
{
    endpoint = NULL;
}

CheckH323TLSProcess::~CheckH323TLSProcess()
{
    delete endpoint;
}

void CheckH323TLSProcess::Main()
{
    PArgList & args = GetArguments();
    args.Parse(
        "h-help."
        "i-interface:"
        "-tls-cafile:"
        "-tls-cert:"
        "-tls-privkey:"
        "-tls-passphrase:"
        "-tls-listenport:"
        "t-trace."
        "o-output:"
        "p-password:"
        "x-listenport:"
        "T-timeout:"
        "u-user:",
        FALSE);

    if (args.GetCount() != 1 || args.HasOption('h'))
    {
        cout << "Usage : " << GetName() << " [options] host\n"
                                           "Options:\n"
                                           "  -i --interface ipnum    : Ignored, the plugin doesn't listen anymore.\n"
                                           "     --tls-cafile         : TLS Certificate Authority File.\n"
                                           "     --tls-cert           : TLS Certificate File.\n"
                                           "     --tls-privkey        : TLS Private Key File.\n"
                                           "     --tls-passphrase     : TLS Private Key PassPhrase.\n"
                                           "     --tls-listenport     : Ignored, the plugin doesn't listen anymore.\n"
                                           "  -t --trace              : Enable trace, use multiple times for more detail.\n"
                                           "  -o --output             : File for trace output.\n"
                                           "  -p --password pw        : Gatekeeper Password.\n"
                                           "  -u --user alias         : Alias to register (default: check_h323_tls).\n"
                                           "  -T --timeout sec        : Timeout for the whole check (default: 10).\n"
                                           "  -x --listenport         : Ignored, the plugin doesn't listen anymore.\n"
                                           "  -h --help               : This help message.\n"
             << endl;
        _exit(args.HasOption('h') ? STATE_OK : STATE_UNKNOWN);
    }

    unsigned long timeout = 10;
    if (args.HasOption('T') && !ParseNumber(args.GetOptionString('T'), 1, 3600, timeout))
        Result(STATE_UNKNOWN, "invalid timeout " + args.GetOptionString('T'));

    if (args.GetOptionCount('t') > 0)
    {
        PTrace::Initialise(args.GetOptionCount('t'),
                           args.HasOption('o') ? (const char *)args.GetOptionString('o') : NULL,
                           PTrace::DateAndTime | PTrace::TraceLevel | PTrace::FileAndLine);
    }

    new WatchdogThread((unsigned)timeout);

    endpoint = new CheckH323TLSEndpoint;
    endpoint->Initialise(args);
}

CheckH323TLSEndpoint::CheckH323TLSEndpoint()
{
}

CheckH323TLSEndpoint::~CheckH323TLSEndpoint()
{
}

PBoolean CheckH323TLSEndpoint::Initialise(PArgList & args)
{
    host = args.GetParameter(0);

    if (args.HasOption('u'))
    {
        PStringArray aliases = args.GetOptionString('u').Tokenise(" ,;\n");
        SetLocalUserName(aliases[0]);
        for (PINDEX i = 1; i < aliases.GetSize(); i++)
            AddAliasName(aliases[i]);
    }
    else {
        SetLocalUserName("check_h323_tls");
    }

    // Load the base featureSet
    LoadBaseFeatureSet();

#ifdef H323_H46018
    H46018Enable(PFalse);
#endif
#ifdef H323_H46023
    H46023Enable(false);
#endif

    DisableH245Tunneling(false);                                        // Tunneling must be used with TLS
    TLS_SetCipherList("ALL:!aNULL:!LOW:!EXP:!MD5:!RC4:@STRENGTH:@SECLEVEL=1"); // set to level 1 so OpenSSL 1.1.0 will allow SHA1
    if (args.HasOption("tls-cafile") && !TLS_SetCAFile(args.GetOptionString("tls-cafile")))
    {
        Result(STATE_CRITICAL, "Can not load TLS CA file");
    }
    if (args.HasOption("tls-cert") && !TLS_SetCertificate(args.GetOptionString("tls-cert")))
    {
        Result(STATE_CRITICAL, "Can not load TLS certificate");
    }
    if (args.HasOption("tls-privkey"))
    {
        PString passphrase = PString();
        if (args.HasOption("tls-passphrase"))
            passphrase = args.GetOptionString("tls-passphrase");
        if (!TLS_SetPrivateKey(args.GetOptionString("tls-privkey"), passphrase))
        {
            Result(STATE_CRITICAL, "Can not load TLS private key");
        }
    }
    // TLS_Initialise() always starts a listener, but H.460.17 only uses the outgoing connection:
    // bind it to the loopback interface and remove it right away, so we never accept calls from the network.
    // Use a random port from the dynamic range instead of the default 1720, so we never take the port away
    // from a gatekeeper that is just starting on this host. If the port is in use, the listener simply isn't started.
    WORD tlsListenPort = (WORD)(49152 + PRandom::Number() % 16384);
    if (!TLS_Initialise(PIPSocket::Address::GetLoopback(), tlsListenPort))
    {
        Result(STATE_CRITICAL, "Can not enable TLS");
    }
    RemoveListener(NULL);

    if (args.HasOption('p'))
    {
        SetGatekeeperPassword(args.GetOptionString('p'));
    }

    startTime = PTime();

    if (H46017CreateConnection(host, false))
    {
        Result(STATE_OK, "Registered with " + host + ResponseTime());
    }
    Result(STATE_CRITICAL, "Could not register with " + host);
    return FALSE;
}

// PTime::GetMicrosecond() is only the fraction of the current second, so include the seconds
PString CheckH323TLSEndpoint::ResponseTime() const
{
    const PTime now;
    double responseTime = (double)(now.GetTimeInSeconds() - startTime.GetTimeInSeconds())
        + (now.GetMicrosecond() - startTime.GetMicrosecond()) / 1000000.0;
    if (responseTime < 0)
        responseTime = 0; // system clock was set back during the check
    return psprintf(" | responseTime=%.6fs", responseTime);
}

void CheckH323TLSEndpoint::OnSecureSignallingChannel(bool isSecured)
{
    if (!isSecured)
        Result(STATE_CRITICAL, "Can not enable TLS");
}

void CheckH323TLSEndpoint::OnGatekeeperConfirm()
{
    Result(STATE_OK, "GatekeeperConfirm from " + host + ResponseTime());
}

void CheckH323TLSEndpoint::OnGatekeeperReject()
{
    Result(STATE_OK, "GatekeeperReject from " + host + ResponseTime());
}

void CheckH323TLSEndpoint::OnRegistrationReject()
{
    Result(STATE_OK, "RegistrationReject from " + host + ResponseTime());
}
