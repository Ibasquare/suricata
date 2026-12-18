.. role:: example-rule-emphasis

GOOSE Keywords
==============

GOOSE (Generic Object Oriented Substation Event, IEC 61850-8-1) is the
protocol that protection relays and other intelligent electronic
devices (IEDs) in electrical substations use to publish their state,
such as a trip order, to the devices that subscribe to it. GOOSE runs
directly on Ethernet, Ethernet type ``0x88B8``, usually with a VLAN
tag, without IP.

Each publisher sends its message again and again: every
``time_allowed_to_live`` milliseconds while nothing changes, and in a
fast burst when the values of its data set change. The state number
``stNum`` grows by one on each change, and the sequence number
``sqNum`` counts the repetitions of a state.

The GOOSE keywords match on Ethernet packets, so rules that use them
are ``ether`` rules.

Sticky buffers are expected to be followed by one or more
:doc:`payload-keywords`.

goose.gocbref
-------------

Sticky buffer to match on ``gocbRef``, the reference of the GOOSE
control block that publishes the message, such as
``IED1CTRL/LLN0$GO$gcb01``.

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"GOOSE control block"; :example-rule-emphasis:`goose.gocbref; content:"IED1CTRL/LLN0$GO$gcb01"; bsize:22;` sid:1; rev:1;)

``goose.gocbref`` is a 'sticky buffer'.

``goose.gocbref`` can be used as ``fast_pattern``.

The buffer can be used with :doc:`datasets` to check that the control
blocks seen on a network are the ones expected, listed one per line in
the file that ``load`` names::

    alert ether any any -> any any (msg:"GOOSE control block not in the list"; goose.gocbref; dataset:isnotset,goose-gocbref,type string,load gocbref.lst; sid:2; rev:1;)

goose.datset
------------

Sticky buffer to match on ``datSet``, the reference of the data set
the message carries.

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"GOOSE trip data set"; :example-rule-emphasis:`goose.datset; content:"$DS_Trip"; endswith;` sid:3; rev:1;)

``goose.datset`` is a 'sticky buffer'.

``goose.datset`` can be used as ``fast_pattern``.

goose.goid
----------

Sticky buffer to match on ``goID``, the identifier of the message. The
field is optional: messages without it do not match.

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"GOOSE message identifier"; :example-rule-emphasis:`goose.goid; content:"IED1_Trip";` sid:4; rev:1;)

``goose.goid`` is a 'sticky buffer'.

``goose.goid`` can be used as ``fast_pattern``.

goose.appid
-----------

Match on the application identifier of the GOOSE header.

goose.appid uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.

Syntax::

 goose.appid:[op]<number>

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"GOOSE APPID 0x1001"; :example-rule-emphasis:`goose.appid:0x1001;` sid:5; rev:1;)

goose.stnum
-----------

Match on ``stNum``, the state number of the message.

goose.stnum uses an :ref:`unsigned 32-bit integer <rules-integer-keywords>`.

Syntax::

 goose.stnum:[op]<number>

Example rule, a change of the state of a trip data set:

.. container:: example-rule

    alert ether any any -> any any (msg:"GOOSE trip state change"; goose.datset; content:"$DS_Trip"; endswith; :example-rule-emphasis:`goose.stnum:>1; goose.sqnum:0;` sid:6; rev:1;)

goose.sqnum
-----------

Match on ``sqNum``, the sequence number of the message.

goose.sqnum uses an :ref:`unsigned 32-bit integer <rules-integer-keywords>`.

Syntax::

 goose.sqnum:[op]<number>

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"GOOSE first message of a state"; :example-rule-emphasis:`goose.sqnum:0;` sid:7; rev:1;)

Decoder events
--------------

The GOOSE decoder sets these events, which can be matched with
``decode-event``:

* ``goose.pkt_too_small``: the packet is shorter than the GOOSE header;
* ``goose.invalid_length``: the Length of the header is shorter than
  the header or goes past the end of the packet;
* ``goose.invalid_pdu``: the PDU is not a valid ``IECGoosePdu``;
* ``goose.unsupported_pdu``: the PDU is a GSE management PDU, which is
  not decoded;
* ``goose.dataset_entries_mismatch``: ``numDatSetEntries`` differs from
  the number of values sent.
