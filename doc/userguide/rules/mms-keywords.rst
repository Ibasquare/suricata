MMS Keywords
============

MMS (Manufacturing Message Specification, ISO 9506) is the client and
server protocol of IEC 61850 and of TASE.2 (IEC 60870-6, also known as
ICCP). It runs over the OSI upper layers (ACSE, presentation and session)
and COTP, carried in TPKT over TCP, by default on port 102.

Suricata reads each layer and creates one transaction, in the direction
it was sent, for:

* each COTP connection request, confirm, disconnect or error TPDU;
* each session connection SPDU (connect, accept, refuse, finish,
  disconnect or abort), with the ACSE APDU and the MMS PDU it carries,
  such as an association request and its initiate request;
* each MMS PDU of the data transfer.

The data TPDUs of a TSDU are put back together before they are read, up
to ``max-tsdu-size`` octets.

The parser is disabled by default. Enable it in ``suricata.yaml``::

  app-layer:
    protocols:
      mms:
        enabled: yes
        detection-ports:
          dp: 102

Port 102 is also used by other protocols over COTP, such as S7comm. The
protocol detection only accepts a stream whose first data TPDU starts
with a session SPDU of MMS.

The names of the objects that a PDU reads, writes or lists show which
application uses the association. Item identifiers of the form
``LNName$FC$...``, with a functional constraint of IEC 61850-8-1, show
IEC 61850. Object names of IEC 60870-6-503, such as ``Bilateral_Table_ID``
or ``Transfer_Set_Name``, show TASE.2. Once a PDU has shown it, every
later transaction of the association has the same application.

The keywords below use :ref:`unsigned integers <rules-integer-keywords>`
or are sticky buffers. Those that name values can also be given the name.

Example rule that matches an IEC 61850 control (an ``Oper`` attribute
written) from a host other than the SCADA server::

  alert mms !$SCADA_SERVERS any -> any 102 (msg:"MMS control from an unknown host"; \
      mms.confirmed_service:write; mms.name; content:"$CO$"; content:"$Oper"; endswith; \
      sid:1;)

mms.pdu_type
------------

Match on the type of the MMS PDU: ``confirmed_request`` (0),
``confirmed_response`` (1), ``confirmed_error`` (2), ``unconfirmed`` (3),
``reject`` (4), ``cancel_request`` (5), ``cancel_response`` (6),
``cancel_error`` (7), ``initiate_request`` (8), ``initiate_response`` (9),
``initiate_error`` (10), ``conclude_request`` (11), ``conclude_response``
(12) or ``conclude_error`` (13).

``mms.pdu_type`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

See ``suricata --list-keywords=json | jq '."mms.pdu_type".enum_values'``

Examples::

  mms.pdu_type:initiate_request;
  mms.pdu_type:reject;

mms.confirmed_service
---------------------

Match on the service of a confirmed request, response or error, as
numbered by ISO 9506-2. Named values include ``get_name_list`` (1),
``identify`` (2), ``read`` (4), ``write`` (5),
``get_variable_access_attributes`` (6), ``define_named_variable_list``
(11), ``delete_named_variable_list`` (13), ``obtain_file`` (46),
``file_open`` (72), ``file_delete`` (76) and ``file_directory`` (77).

``mms.confirmed_service`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

See ``suricata --list-keywords=json | jq '."mms.confirmed_service".enum_values'``

Examples::

  mms.confirmed_service:write;
  mms.confirmed_service:71-78;

The second example matches the file services, from ``file_open`` (72) to
``file_directory`` (77): a range excludes its bounds.

mms.unconfirmed_service
-----------------------

Match on the service of an unconfirmed PDU: ``information_report`` (0),
``unsolicited_status`` (1) or ``event_notification`` (2). IEC 61850
reports and TASE.2 data set transfers are information reports.

``mms.unconfirmed_service`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

See ``suricata --list-keywords=json | jq '."mms.unconfirmed_service".enum_values'``

Example::

  mms.unconfirmed_service:information_report;

mms.invoke_id
-------------

Match on the invoke ID of a confirmed request, response or error, of a
cancel PDU, or of the PDU that a reject refers to.

``mms.invoke_id`` uses an :ref:`unsigned 32-bit integer <rules-integer-keywords>`.

Example::

  mms.invoke_id:>1000;

mms.application
---------------

Match on the application of the association: ``iec61850`` (1) or
``tase2`` (2). The keyword does not match until a PDU of the
association has shown its application.

``mms.application`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

See ``suricata --list-keywords=json | jq '."mms.application".enum_values'``

Example::

  mms.application:tase2;

mms.domain
----------

Sticky buffer to match on the domains that the PDU names: the domains of
its domain-specific variables and named variable lists, and the domain
of a name list request of domain scope. In IEC 61850 a domain is a
logical device; in TASE.2, a bilateral table.

``mms.domain`` supports :doc:`multi-buffer-matching`.

Example::

  mms.domain; content:"CTRL"; endswith;

mms.name
--------

Sticky buffer to match on the identifiers of the variables and named
variable lists of the PDU, without their domain.

``mms.name`` supports :doc:`multi-buffer-matching`.

Examples::

  mms.name; content:"$CO$";
  mms.name; content:"Transfer_Set_Name"; bsize:17;

mms.file_name
-------------

Sticky buffer to match on the file names of a file service request or
of a file directory response. A file name made of several parts is
joined with ``/``.

``mms.file_name`` supports :doc:`multi-buffer-matching`.

Example::

  mms.confirmed_service:file_delete; mms.file_name; content:".cid"; endswith;

Frames
------

The ``frame`` keyword can match the raw bytes of:

* ``mms.tpkt``: a whole TPKT, from its version octet;
* ``mms.tpdu``: the COTP TPDU that a TPKT holds.

Example that matches a COTP connection request::

  alert mms any any -> any 102 (msg:"COTP connection request"; \
      frame:mms.tpdu; content:"|e0|"; offset:1; depth:1; sid:2;)

Events
------

The parser sets these app-layer events, which
``rules/mms-events.rules`` turns into alerts:

* ``mms.invalid_tpkt``: the data is not a TPKT, of version 3 and at
  least 7 octets long. The parser stops on that connection;
* ``mms.invalid_tpdu``: the TPKT does not hold a valid COTP TPDU;
* ``mms.invalid_spdu``: the TSDU is not a session SPDU that MMS uses;
* ``mms.invalid_ppdu``: the user data of the session SPDU is not a
  valid presentation PPDU, or does not hold an ACSE APDU where one is
  expected;
* ``mms.invalid_pdu``: a presentation data value is not a MMS PDU or an
  ACSE APDU;
* ``mms.malformed_pdu``: the content of a MMS PDU could not all be
  read, or uses an unknown service;
* ``mms.tsdu_too_large``: a TSDU is longer than
  ``app-layer.protocols.mms.max-tsdu-size``. It is dropped;
* ``mms.too_many_transactions``: more PDUs are waiting for inspection
  than ``app-layer.protocols.mms.max-tx`` allows.
