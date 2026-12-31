/*
 * check_h323_tls.h - A H.323 over TLS monitoring plugin
 *
 * License: GPL
 *
 * (c) Relaxed Communications GmbH, 2021
 *     jan@willamowius.de, https://www.willamowius.com
 *
 */

#ifndef CHECK_H323_TLS_H
#define CHECK_H323_TLS_H

#include <ptlib.h>
#include <ptlib/sockets.h>
#include <h323.h>

#define MAJOR_VERSION 1
#define MINOR_VERSION 0
#define BUILD_TYPE ReleaseCode
#define BUILD_NUMBER 0

class CheckH323TLSEndpoint : public H323EndPoint
{
public:
    CheckH323TLSEndpoint();
    ~CheckH323TLSEndpoint();

#ifdef H323_TLS
    virtual void OnSecureSignallingChannel(bool isSecured);
#endif
    virtual void OnGatekeeperConfirm();
    virtual void OnGatekeeperReject();
    virtual void OnRegistrationReject();

    PBoolean Initialise(PArgList &);

protected:
    PString ResponseTime() const;

    PString host;
    PTime startTime;
};

// monitoring plugin exit codes
enum { STATE_OK = 0, STATE_WARNING = 1, STATE_CRITICAL = 2, STATE_UNKNOWN = 3 };

// print the check result and terminate, only the first caller wins
void Result(int state, const PString & msg);

// make sure the check ends after a fixed time, even if the server doesn't answer
class WatchdogThread : public PThread
{
    PCLASSINFO(WatchdogThread, PThread)
public:
    WatchdogThread(unsigned seconds)
        : PThread(65536, AutoDeleteThread, NormalPriority, "Watchdog"), m_seconds(seconds) { Resume(); }
    void Main();
protected:
    unsigned m_seconds;
};

class CheckH323TLSProcess : public PProcess
{
public:
    CheckH323TLSProcess();
    ~CheckH323TLSProcess();

    void Main();

protected:
    CheckH323TLSEndpoint *endpoint;
};

#endif
