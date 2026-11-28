#include "httpclient.h"

#include "scope.h"
#include "buffer.h"
#include "endpoint.h"
#include "eventloop.h"
#include "configuration.h"
#include "tlsthread.h"
#include "event.h"


class HttpClientData
    : public Garbage
{
public:
    HttpClientData()
        : owner( 0 ), response( 0 ), log( 0 ),
          port( 80 ), tls( false ), sent( false ), notified( false ) {}

    EventHandler * owner;
    HttpResponse * response;
    Log * log;
    EString host;
    EString path;
    uint port;
    bool tls;
    bool sent;
    bool notified;
    EString pending;
    EString error;
};


/*! \class HttpClient httpclient.h

    Fetches a single HTTP resource.

    This class does not reuse connections, and does not follow redirects,
    since a redirect needs a new connection anyway. It's quite remarkably
    simple, overall.
*/


/*! Connects to the server named in \a url and notifies \a owner
    whenever something happens. The caller must then call get() or
    post(); nothing is sent until it does.

    If \a url cannot be parsed, or names a scheme we cannot speak,
    done() is true at once and error() says why.
*/

HttpClient::HttpClient( const EString & url, EventHandler * owner )
    : Connection(), d( new HttpClientData )
{
    d->owner = owner;
    d->response = new HttpResponse;
    d->log = new Log;
    Scope x( d->log );

    EString u( url.simplified() );
    int s = u.find( "://" );
    if ( s < 0 ) {
        finish( "No scheme in URL: " + url.quoted() );
        return;
    }

    EString scheme( u.mid( 0, s ).lower() );
    if ( scheme == "http" ) {
        d->port = 80;
    }
    else if ( scheme == "https" ) {
        d->port = 443;
        d->tls = true;
    }
    else {
        finish( "Unsupported URL scheme: " + scheme.quoted() );
        return;
    }

    EString rest( u.mid( s + 3 ) );
    int slash = rest.find( '/' );
    EString authority;
    if ( slash < 0 ) {
        authority = rest;
        d->path = "/";
    }
    else {
        authority = rest.mid( 0, slash );
        d->path = rest.mid( slash );
    }

    if ( authority.find( '@' ) >= 0 ) {
        // userinfo in the URL would mean sending credentials we never
        // agreed to send. RFC9110 deprecates it; we refuse it.
        finish( "Userinfo in URL: " + url.quoted() );
        return;
    }

    int colon = authority.find( ':' );
    if ( authority.startsWith( "[" ) ) {
        int bracket = authority.find( ']' );
        if ( bracket < 0 ) {
            finish( "Unterminated IPv6 address: " + authority.quoted() );
            return;
        }
        d->host = authority.mid( 1, bracket - 1 );
        colon = authority.find( ':', bracket );
    }
    else if ( colon >= 0 ) {
        d->host = authority.mid( 0, colon );
    }
    else {
        d->host = authority;
    }

    if ( colon >= 0 ) {
        bool ok = false;
        d->port = authority.mid( colon + 1 ).number( &ok );
        if ( !ok || !d->port || d->port > 65535 ) {
            finish( "Bad port in URL: " + url.quoted() );
            return;
        }
    }

    if ( d->host.isEmpty() ) {
        finish( "No host in URL: " + url.quoted() );
        return;
    }

    if ( d->tls && !TlsThread::canVerify() ) {
        finish( "Cannot verify TLS servers, so refusing to fetch " +
                url.quoted() );
        return;
    }

    log( "Fetching " + url );
    if ( connect( d->host, d->port ) < 0 ) {
        finish( "Cannot connect to " + d->host );
        return;
    }
    setTimeoutAfter( 30 );
    EventLoop::global()->addConnection( this );
}


/*! Sends a GET request. */

void HttpClient::get()
{
    request( "GET", "", "" );
}


/*! Sends a POST request with the given content \a type and \a body. */

void HttpClient::post( const EString & type, const EString & body )
{
    request( "POST", type, body );
}


void HttpClient::request( const EString & method,
                          const EString & type,
                          const EString & body )
{
    if ( d->sent || done() )
        return;
    d->sent = true;

    EString r( method );
    r.append( " " );
    r.append( d->path );
    r.append( " HTTP/1.1\r\nHost: " );
    r.append( d->host );
    if ( ( d->tls && d->port != 443 ) || ( !d->tls && d->port != 80 ) ) {
        r.append( ":" );
        r.appendNumber( d->port );
    }
    r.append( "\r\nUser-Agent: Archiveopteryx/" );
    r.append( Configuration::compiledIn( Configuration::Version ) );
    r.append( "\r\nAccept: application/json, */*"
              "\r\nConnection: close\r\n" );
    if ( !body.isEmpty() ) {
        r.append( "Content-Type: " );
        r.append( type );
        r.append( "\r\nContent-Length: " );
        r.appendNumber( body.length() );
        r.append( "\r\n" );
    }
    r.append( "\r\n" );
    r.append( body );

    if ( state() == Connected )
        enqueue( r );
    else
        d->pending = r;
}


void HttpClient::react( Event e )
{
    Scope x( d->log );

    switch ( e ) {
    case Connect:
        setTimeoutAfter( 30 );
        if ( d->tls )
            startTls( true, d->host );
        if ( !d->pending.isEmpty() ) {
            enqueue( d->pending );
            d->pending.truncate();
        }
        break;

    case Read:
        setTimeoutAfter( 30 );
        d->response->parse( readBuffer() );
        if ( d->response->state() == HttpResponse::Done )
            finish( "" );
        else if ( d->response->state() == HttpResponse::Broken )
            finish( d->response->error() );
        break;

    case Timeout:
        finish( "Timeout talking to " + d->host );
        break;

    case Error:
        finish( "Error talking to " + d->host );
        break;

    case Close:
        d->response->setClosed();
        if ( d->response->state() == HttpResponse::Done )
            finish( "" );
        else
            finish( d->response->error() );
        break;

    case Shutdown:
        finish( "Shutting down" );
        break;
    }
}


/*! Returns true once the response is complete or has failed. */

bool HttpClient::done() const
{
    return d->notified;
}


/*! Returns an empty string if the fetch worked, and a description of
    the problem if it didn't.
*/

EString HttpClient::error() const
{
    return d->error;
}


/*! Returns the response, which is worth looking at only if error()
    is empty.
*/

HttpResponse * HttpClient::response() const
{
    return d->response;
}


/*! Returns the host this client was pointed at. */

EString HttpClient::host() const
{
    return d->host;
}


/*! Returns the path this client asked for. */

EString HttpClient::path() const
{
    return d->path;
}


/*! Records \a e as the error, if any, closes the connection and tells
    the owner. Does nothing the second and later times it's called, so
    the owner is notified exactly once.
*/

void HttpClient::finish( const EString & e )
{
    if ( d->notified )
        return;

    d->error = e;
    d->notified = true;
    if ( !e.isEmpty() )
        log( e, Log::Error );
    if ( valid() )
        close();
    if ( d->owner )
        d->owner->notify();
}
