.. role:: example-rule-emphasis

Sampled Values Keywords
=======================

Sampled Values (IEC 61850-9-2) is the protocol that merging units in
electrical substations use to stream the currents and voltages they
measure to protection relays and meters. It runs directly on Ethernet,
Ethernet type ``0x88BA``, usually with a VLAN tag, without IP. The
header is the same as for GOOSE.

A merging unit sends thousands of frames per second, each with one or
more ASDUs. An ASDU carries the values of a data set at one instant and
its sample counter ``smpCnt``, which grows by one per sample and wraps
to 0 every second; a merging unit synchronised to a clock sends 0 at
the start of each second. In the 9-2LE profile for protection, each
frame has one ASDU of 4 currents and 4 voltages at 80 samples per
nominal period, that is 4000 frames per second at 50 Hz.

All the ASDUs of a frame come from the same sampled value control
block, so ``sv.svid``, ``sv.datset``, ``sv.confrev`` and
``sv.smpsynch`` match on the first ASDU of the frame.

The Sampled Values keywords match on Ethernet packets, so rules that
use them are ``ether`` rules.

Sticky buffers are expected to be followed by one or more
:doc:`payload-keywords`.

sv.svid
-------

Sticky buffer to match on ``svID``, the identifier of the sampled
value control block that sends the samples, such as ``MU01``.

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"SV stream MU01"; :example-rule-emphasis:`sv.svid; content:"MU01"; bsize:4;` sid:1; rev:1;)

``sv.svid`` is a 'sticky buffer'.

``sv.svid`` can be used as ``fast_pattern``.

The buffer can be used with :doc:`datasets` to check that the streams
seen on a process bus are the ones expected:

.. container:: example-rule

    alert ether any any -> any any (msg:"SV stream not in the list"; :example-rule-emphasis:`sv.svid; dataset:isnotset,sv-svid,type string,load svid.lst;` sid:2; rev:1;)

sv.datset
---------

Sticky buffer to match on ``datSet``, the reference of the data set the
samples belong to. The field is optional, and not sent in the 9-2LE
profile: frames without it do not match.

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"SV data set"; :example-rule-emphasis:`sv.datset; content:"$PhsMeas1"; endswith;` sid:3; rev:1;)

``sv.datset`` is a 'sticky buffer'.

``sv.datset`` can be used as ``fast_pattern``.

sv.appid
--------

Match on the application identifier of the header.

sv.appid uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.

Syntax::

 sv.appid:[op]<number>

The standard reserves the range ``0x4000`` to ``0x7FFF`` for Sampled
Values. Example rule, an APPID out of that range (ranges exclude their
bounds, see :ref:`rules-integer-keywords`):

.. container:: example-rule

    alert ether any any -> any any (msg:"SV APPID out of range"; :example-rule-emphasis:`sv.appid:!0x3fff-0x8000;` sid:4; rev:1;)

sv.num_asdu
-----------

Match on ``noASDU``, the number of ASDUs the frame announces.

sv.num_asdu uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.

Syntax::

 sv.num_asdu:[op]<number>

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"SV frame of more than one ASDU"; :example-rule-emphasis:`sv.num_asdu:>1;` sid:5; rev:1;)

sv.smpcnt
---------

Match on ``smpCnt``, the sample counter of the ASDUs of the frame.

sv.smpcnt uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.

sv.smpcnt is also a :ref:`multi-integer <multi-integers>`: without an
index, it matches if the counter of any ASDU of the frame matches.

Syntax::

 sv.smpcnt:[op]<number>[,index]

Example rule, a counter that does not fit a stream of 4000 samples per
second:

.. container:: example-rule

    alert ether any any -> any any (msg:"SV sample counter out of range"; sv.svid; content:"MU01"; bsize:4; :example-rule-emphasis:`sv.smpcnt:>3999;` sid:6; rev:1;)

sv.confrev
----------

Match on ``confRev``, the configuration revision of the control block.

sv.confrev uses an :ref:`unsigned 32-bit integer <rules-integer-keywords>`.

Syntax::

 sv.confrev:[op]<number>

Example rule:

.. container:: example-rule

    alert ether any any -> any any (msg:"SV unexpected configuration revision"; sv.svid; content:"MU01"; bsize:4; :example-rule-emphasis:`sv.confrev:!1;` sid:7; rev:1;)

sv.smpsynch
-----------

Match on ``smpSynch``, how the samples are synchronised: 0 when they
are not, 1 when they are synchronised to a local clock, 2 to a global
clock, and 5 to 254 to the time source of that identifier. The field is
optional: frames without it do not match.

sv.smpsynch uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

Syntax::

 sv.smpsynch:[op]<number>

Example rule, a merging unit that lost its clock:

.. container:: example-rule

    alert ether any any -> any any (msg:"SV samples not synchronised"; :example-rule-emphasis:`sv.smpsynch:0;` sid:8; rev:1;)

Decoder events
--------------

The Sampled Values decoder sets these events, which can be matched
with ``decode-event``:

* ``sv.pkt_too_small``: the packet is shorter than the header;
* ``sv.invalid_length``: the Length of the header is shorter than the
  header or goes past the end of the packet;
* ``sv.invalid_pdu``: the PDU is not a valid ``savPdu``, or one of its
  ASDUs is not valid;
* ``sv.asdu_count_mismatch``: ``noASDU`` differs from the number of
  ASDUs sent.
