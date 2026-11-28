#include "httpclient.h"

#include "dict.h"
#include "scope.h"
#include "buffer.h"
#include "endpoint.h"
#include "eventloop.h"
#include "configuration.h"
#include "event.h"


class HttpResponseData
    : public Garbage
{
public:
    HttpResponseData()
        : state( HttpResponse::Status ), status( 0 ),
          length( UINT_MAX ), chunk( 0 ) {}

    HttpResponse::State state;
    uint status;
    uint length;
    uint chunk;
    EString body;
    EString error;
    EStringList lines;
    Dict<EString> fields;
};


/*! \class HttpResponse httpclient.h

    An HTTP response, largely a parser.

    This knows nothing about sockets. A server (or unit test) provides the
    bytes, and this parses.
*/


/*! Constructs an empty response, in the Status state. */

HttpResponse::HttpResponse()
    : d( new HttpResponseData )
{
}


/*! Returns the parser's state. Done means that a complete response
    has been seen, Broken that none ever will be (and error() will have a
    reason).
*/

HttpResponse::State HttpResponse::state() const
{
    return d->state;
}


/*! Returns the status code, or 0 if the status line hasn't been
    parsed yet.
*/

uint HttpResponse::status() const
{
    return d->status;
}


/*! Returns the value of header field \a name, which is matched
    case-insensitively, or an empty string if there is no such field.
*/

EString HttpResponse::field( const EString & name ) const
{
    EString * v = d->fields.find( name.lower() );
    if ( !v )
        return "";
    return *v;
}


/*! Returns the response body, which is empty until state() is Done. */

EString HttpResponse::body() const
{
    return d->body;
}


/*! Returns a description of why state() is Broken, or an empty
    string if it isn't.
*/

EString HttpResponse::error() const
{
    return d->error;
}


/*! Returns the largest body this parser will accept, which is large
    enough for REST by design, not much larger than that.
*/

uint HttpResponse::maxBodySize()
{
    return 1024 * 1024;
}


/*! Returns the longest status, header or chunk-size line accepted. */

uint HttpResponse::maxLineLength()
{
    return 8192;
}


/*! Parses as much of \a b as it can, consuming what it parses. Call
    this each time more data arrives.
*/

void HttpResponse::parse( Buffer * b )
{
    State s;
    uint n;
    do {
        s = d->state;
        n = b->size();
        switch ( d->state ) {
        case Status:
            parseStatus( b );
            break;
        case Fields:
            parseFields( b );
            break;
        case Body:
            parseBody( b );
            break;
        case Chunk:
            parseChunk( b );
            break;
        case Trailer:
            parseTrailer( b );
            break;
        case Done:
        case Broken:
            return;
        }
    } while ( d->state != s || b->size() != n );
}


/*! Records that the peer closed the connection. A response framed by
    neither Content-Length nor chunking ends here; anything else was
    truncated.
*/

void HttpResponse::setClosed()
{
    if ( d->state == Body && d->length == UINT_MAX )
        d->state = Done;
    else if ( d->state != Done && d->state != Broken )
        fail( "Server closed the connection in mid-response" );
}


void HttpResponse::parseStatus( Buffer * b )
{
    EString * l = b->removeLine( maxLineLength() );
    if ( !l ) {
        if ( b->size() > maxLineLength() )
            fail( "Overlong status line" );
        return;
    }

    EString s( l->simplified() );
    if ( !s.startsWith( "HTTP/" ) ) {
        fail( "Not an HTTP response: " + s.mid( 0, 40 ).quoted() );
        return;
    }

    bool ok = false;
    d->status = s.section( " ", 2 ).number( &ok );
    if ( !ok || d->status < 100 || d->status > 599 ) {
        fail( "Bad status code: " + s.section( " ", 2 ).quoted() );
        return;
    }

    d->state = Fields;
}


void HttpResponse::parseFields( Buffer * b )
{
    while ( d->state == Fields ) {
        EString * l = b->removeLine( maxLineLength() );
        if ( !l ) {
            if ( b->size() > maxLineLength() )
                fail( "Overlong header line" );
            return;
        }
        if ( l->isEmpty() ) {
            fold();
            return;
        }
        if ( d->lines.count() >= 100 ) {
            fail( "Too many header lines" );
            return;
        }
        d->lines.append( l );
    }
}


/*! Turns the collected header lines into fields, undoing RFC9112
    line folding, and then works out how the body is framed.
*/

void HttpResponse::fold()
{
    EString name;
    EString value;
    EStringList::Iterator i( d->lines );
    while ( i ) {
        if ( i->startsWith( " " ) || i->startsWith( "\t" ) ) {
            value.append( " " );
            value.append( i->simplified() );
        }
        else {
            store( name, value );
            int c = i->find( ':' );
            if ( c < 0 ) {
                fail( "Header line without a colon: " +
                      i->mid( 0, 40 ).quoted() );
                return;
            }
            name = i->mid( 0, c ).lower();
            value = i->mid( c + 1 ).simplified();
        }
        ++i;
    }
    store( name, value );
    d->lines.clear();
    frame();
}


void HttpResponse::store( const EString & name, const EString & value )
{
    if ( name.isEmpty() )
        return;
    // a repeated field is a comma-separated list, per RFC9110
    EString * old = d->fields.find( name );
    if ( old ) {
        old->append( ", " );
        old->append( value );
    }
    else {
        d->fields.insert( name, new EString( value ) );
    }
}


void HttpResponse::frame()
{
    if ( d->status < 200 ) {
        // an interim response. forget it and read the real one.
        d->status = 0;
        d->fields.clear();
        d->state = Status;
        return;
    }

    if ( field( "transfer-encoding" ).lower().contains( "chunked" ) ) {
        d->state = Chunk;
        return;
    }

    EString cl( field( "content-length" ) );
    if ( !cl.isEmpty() ) {
        bool ok = false;
        d->length = cl.number( &ok );
        if ( !ok ) {
            fail( "Bad Content-Length: " + cl.quoted() );
            return;
        }
        if ( d->length > maxBodySize() ) {
            fail( "Response body too big: " + cl + " bytes" );
            return;
        }
        d->state = d->length ? Body : Done;
        return;
    }

    if ( d->status == 204 || d->status == 304 ) {
        d->state = Done;
        return;
    }

    // no framing at all: the body ends when the connection does.
    d->length = UINT_MAX;
    d->state = Body;
}


void HttpResponse::parseBody( Buffer * b )
{
    uint n = b->size();
    if ( d->length != UINT_MAX && n > d->length - d->body.length() )
        n = d->length - d->body.length();
    if ( d->body.length() + n > maxBodySize() ) {
        fail( "Response body too big" );
        return;
    }
    if ( n ) {
        d->body.append( b->string( n ) );
        b->remove( n );
    }
    if ( d->length != UINT_MAX && d->body.length() >= d->length )
        d->state = Done;
}


void HttpResponse::parseChunk( Buffer * b )
{
    if ( !d->chunk ) {
        EString * l = b->removeLine( maxLineLength() );
        if ( !l ) {
            if ( b->size() > maxLineLength() )
                fail( "Overlong chunk size line" );
            return;
        }
        if ( l->isEmpty() )
            return; // the CRLF after the preceding chunk's data
        bool ok = false;
        d->chunk = l->section( ";", 1 ).simplified().number( &ok, 16 );
        if ( !ok ) {
            fail( "Bad chunk size: " + l->mid( 0, 40 ).quoted() );
            return;
        }
        if ( !d->chunk ) {
            d->state = Trailer;
            return;
        }
    }

    uint n = b->size();
    if ( n > d->chunk )
        n = d->chunk;
    if ( d->body.length() + n > maxBodySize() ) {
        fail( "Response body too big" );
        return;
    }
    if ( n ) {
        d->body.append( b->string( n ) );
        b->remove( n );
        d->chunk -= n;
    }
}


void HttpResponse::parseTrailer( Buffer * b )
{
    EString * l = b->removeLine( maxLineLength() );
    if ( !l ) {
        if ( b->size() > maxLineLength() )
            fail( "Overlong trailer line" );
        return;
    }
    if ( l->isEmpty() )
        d->state = Done;
}


void HttpResponse::fail( const EString & e )
{
    if ( d->state == Broken )
        return;
    d->error = e;
    d->state = Broken;
}


