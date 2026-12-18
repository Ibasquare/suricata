R-GOOSE and R-SV Keywords
=========================

R-GOOSE and R-SV carry GOOSE and Sampled Values messages over UDP, to a
unicast or multicast IP address, so that they can cross routed
networks. IEC 61850-90-5 defines them. A message starts with a
connectionless transport header (CLTP, ISO/IEC 8602), then a session
header: the session identifier, the SPDU number, the version, the times
of the current and next keys and the key identifier. Version 1 of the
header names the encryption and signature algorithms; version 2 carries
the initialization vector of the encryption. The payload holds one or
more payload elements, each with the APPID and the length of a GOOSE or
Sampled Values APDU. The payload can be encrypted, and a signature can
follow it.

Suricata recognises a flow as ``rgoose`` when its first message has the
session identifier of GOOSE (0xA1), and as ``rsv`` when it has that of
Sampled Values (0xA2). It creates one transaction for each message. It
reads the GOOSE and Sampled Values APDUs of a payload that is not
encrypted; an encrypted payload is not decrypted, but its header is
still logged and matched.

Both parsers are disabled by default. Enable them in ``suricata.yaml``::

  app-layer:
    protocols:
      rgoose:
        enabled: yes
        detection-ports:
          dp: 102
      rsv:
        enabled: yes
        detection-ports:
          dp: 102

The keywords below use :ref:`unsigned integers <rules-integer-keywords>`
or are sticky buffers. A message can carry several APDUs; the keywords
on their fields are :ref:`multi-integers <multi-integers>` or support
:doc:`multi-buffer-matching`.

Example rule that matches a GOOSE message of a trip from a host that is
not one of the protection relays::

  alert rgoose !$RELAYS any -> any 102 (msg:"R-GOOSE trip from an unknown host"; \
      rgoose.gocbref; content:"gcbTrip"; sid:1;)

rgoose.gocbref
--------------

Sticky buffer to match on the GOOSE control block reference (gocbRef)
of the GOOSE APDUs of a message.

``rgoose.gocbref`` supports :doc:`multi-buffer-matching`.

Example::

  rgoose.gocbref; content:"SUB1PROT/LLN0$GO$gcbTrip";

rgoose.datset
-------------

Sticky buffer to match on the data set reference (datSet) of the GOOSE
APDUs of a message.

``rgoose.datset`` supports :doc:`multi-buffer-matching`.

Example::

  rgoose.datset; content:"$dsTrip"; endswith;

rgoose.goid
-----------

Sticky buffer to match on the goID of the GOOSE APDUs of a message that
have one.

``rgoose.goid`` supports :doc:`multi-buffer-matching`.

Example::

  rgoose.goid; content:"SUB1_TRIP";

rgoose.stnum
------------

Match on the state number (stNum) of the GOOSE APDUs of a message.

``rgoose.stnum`` uses an :ref:`unsigned 32-bit integer <rules-integer-keywords>`.
It is a :ref:`multi-integer <multi-integers>`.

Examples::

  rgoose.stnum:1;
  rgoose.stnum:>1000;

rgoose.sqnum
------------

Match on the sequence number (sqNum) of the GOOSE APDUs of a message.

``rgoose.sqnum`` uses an :ref:`unsigned 32-bit integer <rules-integer-keywords>`.
It is a :ref:`multi-integer <multi-integers>`.

Example::

  rgoose.sqnum:0;

rgoose.appid
------------

Match on the APPID of the payload elements of a message, whether or not
the payload is encrypted.

``rgoose.appid`` uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.
It is a :ref:`multi-integer <multi-integers>`.

Example::

  rgoose.appid:0x3001;

rgoose.spdu_number
------------------

Match on the SPDU number of a message, which the publisher increments
for each message it sends.

``rgoose.spdu_number`` uses an :ref:`unsigned 32-bit integer <rules-integer-keywords>`.

Example::

  rgoose.spdu_number:0;

rgoose.key_id
-------------

Match on the key identifier of a message.

``rgoose.key_id`` uses an :ref:`unsigned 32-bit integer <rules-integer-keywords>`.

Example::

  rgoose.key_id:7;

rsv.svid
--------

Sticky buffer to match on the svID of the Sampled Values ASDUs of a
message.

``rsv.svid`` supports :doc:`multi-buffer-matching`.

Example::

  rsv.svid; content:"MU01";

rsv.smpcnt
----------

Match on the sample counter (smpCnt) of the Sampled Values ASDUs of a
message.

``rsv.smpcnt`` uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.
It is a :ref:`multi-integer <multi-integers>`.

Example::

  rsv.smpcnt:0;

rsv.appid
---------

Match on the APPID of the payload elements of a message.

``rsv.appid`` uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.
It is a :ref:`multi-integer <multi-integers>`.

Example::

  rsv.appid:0x4001;

rsv.spdu_number
---------------

Match on the SPDU number of a message.

``rsv.spdu_number`` uses an :ref:`unsigned 32-bit integer <rules-integer-keywords>`.

Example::

  rsv.spdu_number:>4000000000;

rsv.key_id
----------

Match on the key identifier of a message.

``rsv.key_id`` uses an :ref:`unsigned 32-bit integer <rules-integer-keywords>`.

Example::

  rsv.key_id:!7;

Frames
------

The ``frame`` keyword can match the raw bytes of ``rgoose.pdu`` and
``rsv.pdu``: a whole message, from its transport header to its
signature.

Example that matches a message whose session header has version 1::

  alert rgoose any any -> any any (msg:"R-GOOSE session header version 1"; \
      frame:rgoose.pdu; content:"|00 01|"; offset:14; depth:2; sid:2;)

Events
------

The parsers set these app-layer events, named ``rgoose.*`` or ``rsv.*``,
which ``rules/rgoose-events.rules`` and ``rules/rsv-events.rules`` turn
into alerts:

* ``invalid_transport_header``: the message does not start with the
  header of a CLTP unit data TPDU;
* ``invalid_session_header``: the session header does not have its
  common header, or the message ends inside it;
* ``unexpected_spdu_id``: an ``rgoose`` flow carries a message that is
  not GOOSE, or an ``rsv`` flow one that is not Sampled Values;
* ``unsupported_version``: the version of the session header is neither
  1 nor 2. The rest of the message is not read;
* ``invalid_payload_length``: the payload is longer than the rest of the
  message;
* ``invalid_payload``: the header says that the payload is not
  encrypted, but it is not a sequence of GOOSE or Sampled Values APDUs;
* ``too_many_transactions``: more messages are waiting for inspection
  than ``app-layer.protocols.rgoose.max-tx`` or
  ``app-layer.protocols.rsv.max-tx`` allows.
