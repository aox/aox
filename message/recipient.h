// Copyright 2009 The Archiveopteryx Developers <info@aox.org>

#ifndef RECIPIENT_H
#define RECIPIENT_H

#include "estring.h"


class Address;
class Mailbox;


class Recipient
    : public Garbage
{
public:
    Recipient();
    Recipient( Mailbox * );
    Recipient( Address *, Mailbox * );

    void setOriginalRecipient( Address * );
    Address * originalRecipient() const;

    void setFinalRecipient( Address * );
    Address * finalRecipient() const;

    enum Action { Unknown, Failed, Delayed, Delivered, Relayed, Expanded };

    void setNotifyOnSuccess( bool );
    bool notifyOnSuccess() const;

    void setNotifyOnDelay( bool );
    bool notifyOnDelay() const;

    void setNotifyOnFailure( bool );
    bool notifyOnFailure() const;

    void setAction( Action, const EString & );
    Action action() const;
    EString status() const;

    void setRemoteMTA( const EString & );
    EString remoteMTA() const;

    void setDiagnosticCode( const EString & );
    EString diagnosticCode() const;

    void setLastAttempt( class Date * );
    Date * lastAttempt() const;

    void setFinalLogId( const EString & );
    EString finalLogId() const;

    EString plainTextParagraph() const;
    EString dsnParagraph() const;

    void setMailbox( Mailbox * );
    Mailbox * mailbox() const;

    bool valid() const;

    bool operator <=( const Recipient & );

private:
    class RecipientData * d;
};


#endif
