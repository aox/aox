#ifndef HTTPCLIENT_H
#define HTTPCLIENT_H

#include "connection.h"
#include "estring.h"
#include "estringlist.h"


class Buffer;
class EventHandler;


class HttpResponse
    : public Garbage
{
public:
    HttpResponse();

    enum State { Status, Fields, Body, Chunk, Trailer, Done, Broken };
    State state() const;

    void parse( Buffer * );
    void setClosed();

    uint status() const;
    EString field( const EString & ) const;
    EString body() const;
    EString error() const;

    static uint maxBodySize();
    static uint maxLineLength();

private:
    class HttpResponseData * d;

    void parseStatus( Buffer * );
    void parseFields( Buffer * );
    void parseBody( Buffer * );
    void parseChunk( Buffer * );
    void parseTrailer( Buffer * );
    void fold();
    void store( const EString &, const EString & );
    void frame();
    void fail( const EString & );
};


class HttpClient
    : public Connection
{
public:
    HttpClient( const EString &, EventHandler * );

    void react( Event );

    void get();
    void post( const EString &, const EString & );

    bool done() const;
    EString error() const;
    HttpResponse * response() const;

    EString host() const;
    EString path() const;

private:
    class HttpClientData * d;

    void request( const EString &, const EString &, const EString & );
    void finish( const EString & );
};


#endif
