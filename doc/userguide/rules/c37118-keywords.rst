C37.118 Keywords
================

IEEE C37.118.2 carries synchrophasor measurements from phasor measurement
units (PMUs) to phasor data concentrators (PDCs), and from PDCs to other
PDCs and to control centres. A PMU or a PDC sends its configuration
(CFG-1, CFG-2 or CFG-3), a header and data frames; the receiving side
sends commands, to start or stop the data or to ask for a configuration
or the header. Frames run over TCP, by default on port 4712, or over UDP,
by default on port 4713; port 4712 is also used with UDP.

Suricata creates one transaction for each frame, in the direction it was
sent. It keeps the last CFG-2 or CFG-3 of each data stream of a flow, up
to four streams, and reads the data frames of the flow with it. Without
it, only the first STAT word of a data frame can be read.

The parser is disabled by default. Enable it in ``suricata.yaml``::

  app-layer:
    protocols:
      c37118:
        enabled: yes
        tcp:
          detection-ports:
            dp: 4712
        udp:
          detection-ports:
            dp: 4712, 4713

The keywords below use :ref:`unsigned integers <rules-integer-keywords>`
or are sticky buffers. Those that name values can also be given the name.

Example rule that matches a command to stop the data of a PMU, from a
host other than the PDC::

  alert c37118 !$PDC_SERVERS any -> any 4712 (msg:"C37.118 data stopped by an unknown host"; \
      c37118.command:transmission_off; sid:1;)

c37118.frame_type
-----------------

Match on the type of the frame: ``data`` (0), ``header`` (1), ``cfg1``
(2), ``cfg2`` (3), ``command`` (4) or ``cfg3`` (5).

``c37118.frame_type`` uses an :ref:`unsigned 8-bit integer <rules-integer-keywords>`.

See ``suricata --list-keywords=json | jq '."c37118.frame_type".enum_values'``

Examples::

  c37118.frame_type:command;
  c37118.frame_type:cfg3;

c37118.command
--------------

Match on the command of a command frame: ``transmission_off`` (1),
``transmission_on`` (2), ``send_header`` (3), ``send_cfg1`` (4),
``send_cfg2`` (5), ``send_cfg3`` (6) or ``extended_frame`` (8). The codes
from 0x0100 to 0x0fff are user designated, the others are reserved.

``c37118.command`` uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.

See ``suricata --list-keywords=json | jq '."c37118.command".enum_values'``

Examples::

  c37118.command:transmission_off;
  c37118.command:0x00ff-0x1000;

c37118.idcode
-------------

Match on the ID code of the data stream, in the common header of the
frame. A command carries the ID code of the stream it is sent to.

``c37118.idcode`` uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.

Examples::

  c37118.idcode:7734;
  c37118.idcode:>7000;

c37118.stat
-----------

Match on the STAT words of a data frame, one for each PMU in the frame,
in their order. The bits of a STAT word are, from the most significant:
the data error code (2 bits), PMU sync lost, data sorting by arrival,
PMU trigger, configuration change, data modified, time quality (3 bits),
unlocked time (2 bits) and trigger reason (4 bits).

When the configuration of the stream was not seen, only the STAT word of
the first PMU is known.

``c37118.stat`` uses an :ref:`unsigned 16-bit integer <rules-integer-keywords>`.
It is a :ref:`multi-integer <multi-integers>`.

Examples::

  # A PMU that lost its time source.
  c37118.stat:&0x2000=0x2000;
  # The second PMU of a frame, whose data must not be used.
  c37118.stat:&0xc000=0x8000,1;
  # A frame in which every PMU has good data.
  c37118.stat:&0xc000=0,all;

c37118.station_name
-------------------

Sticky buffer to match on the station names of the PMUs of a CFG-1,
CFG-2 or CFG-3. Trailing spaces and NUL octets are removed.

``c37118.station_name`` supports :doc:`multi-buffer-matching`.

Example::

  c37118.frame_type:cfg2; c37118.station_name; content:"NORD";

c37118.header
-------------

Sticky buffer to match on the text of a header frame.

Example::

  c37118.header; content:"400 kV";

Frames
------

The ``frame`` keyword can match the raw bytes of ``c37118.pdu``: a whole
frame, from its SYNC octets to its checksum.

Example that matches a data frame of version 1::

  alert c37118 any any -> any any (msg:"C37.118-2005 data frame"; \
      frame:c37118.pdu; content:"|aa 01|"; startswith; sid:2;)

Events
------

The parser sets these app-layer events, which
``rules/c37118-events.rules`` turns into alerts:

* ``c37118.invalid_sync``: the data does not start with the SYNC octet
  of a frame. Over TCP, the parser stops on that side of the connection;
* ``c37118.invalid_frame_size``: the frame size is smaller than a frame,
  or, over UDP, larger than the datagram. Over TCP, the parser stops on
  that side of the connection;
* ``c37118.unknown_frame_type``: the frame type is 6 or 7;
* ``c37118.checksum_mismatch``: the CRC-CCITT of the frame is not its
  checksum. The frame is still read;
* ``c37118.malformed_frame``: the body of a configuration or command
  frame, or the first STAT word of a data frame, could not be read;
* ``c37118.data_size_mismatch``: a data frame does not have the size
  that its configuration gives;
* ``c37118.unknown_command``: the command is reserved;
* ``c37118.too_many_transactions``: more frames are waiting for
  inspection than ``app-layer.protocols.c37118.max-tx`` allows.
