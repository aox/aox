// Copyright 2009 The Archiveopteryx Developers <info@aox.org>

#ifndef TLSTHREAD_H
#define TLSTHREAD_H

#include "estring.h"


class TlsThread
    : public Garbage
{
public:
    TlsThread( bool = false, const EString & = "" );
    ~TlsThread();

    static void setup();
    static void setupClient();
    static bool canVerify();

    void setServerFD( int );
    void setClientFD( int );

    void start();

    bool broken() const;

    void shutdown();
    bool isShuttingDown() const;

    bool sslErrorSeriousness( int );
    void flushAlert();
    
    void close();

private:
    class TlsThreadData * d;
};

#endif
