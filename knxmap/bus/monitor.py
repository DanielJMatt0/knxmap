import logging
import codecs
import asyncio

from knxmap.bus.tunnel import KnxTunnelConnection
from knxmap.data.constants import *
from knxmap.messages import parse_message, KnxConnectRequest, KnxConnectResponse, \
                            KnxTunnellingRequest, KnxTunnellingAck, KnxConnectionStateResponse, \
                            KnxDisconnectRequest, KnxDisconnectResponse

LOGGER = logging.getLogger(__name__)


class KnxBusMonitor(KnxTunnelConnection):
    """Implementation of bus_monitor_mode and group_monitor_mode."""
    def __init__(self, future, group_monitor=True):
        super().__init__(future)
        self.group_monitor = group_monitor

    def connection_made(self, transport):
        self.transport = transport
        self.peername = self.transport.get_extra_info('peername')
        self.sockname = self.transport.get_extra_info('sockname')
        if self.group_monitor:
            # Create a TUNNEL_LINKLAYER layer request (default)
            connect_request = KnxConnectRequest(sockname=self.sockname)
        else:
            # Create a TUNNEL_BUSMONITOR layer request
            connect_request = KnxConnectRequest(sockname=self.sockname,
                                                layer_type='TUNNEL_BUSMONITOR')
        LOGGER.trace_outgoing(connect_request)
        self.transport.sendto(connect_request.get_message())
        # Send CONNECTIONSTATE_REQUEST to keep the connection alive
        loop = asyncio.get_running_loop()
        loop.call_later(50, self.knx_keep_alive)

    def datagram_received(self, data, addr):
        knx_message = parse_message(data)
        if not knx_message:
            LOGGER.error('Invalid KNX message: {}'.format(data))
            self.knx_tunnel_disconnect()
            self.transport.close()
            self.future.set_result(None)
            return
        knx_message.set_peer(addr)
        LOGGER.trace_incoming(knx_message)
        if isinstance(knx_message, KnxConnectResponse):
            if not knx_message.ERROR:
                if not self.tunnel_established:
                    self.tunnel_established = True
                self.communication_channel = knx_message.communication_channel
            else:
                if not self.group_monitor and knx_message.ERROR_CODE == 0x23:
                    LOGGER.error('Device does not support BUSMONITOR, try --group-monitor instead')
                else:
                    LOGGER.error('Connection setup error: {}'.format(knx_message.ERROR))
                self.transport.close()
                if not self.future.done():
                    self.future.set_result(None)
        elif isinstance(knx_message, KnxTunnellingRequest):
            self.print_message(knx_message)
            if CEMI_PRIMITIVES[knx_message.cemi.message_code] == 'L_Data.con' or \
                    CEMI_PRIMITIVES[knx_message.cemi.message_code] == 'L_Data.ind' or \
                    CEMI_PRIMITIVES[knx_message.cemi.message_code] == 'L_Busmon.ind':
                tunnelling_ack = KnxTunnellingAck(
                    communication_channel=knx_message.communication_channel,
                    sequence_count=knx_message.sequence_counter)
                LOGGER.trace_outgoing(tunnelling_ack)
                self.transport.sendto(tunnelling_ack.get_message())
        elif isinstance(knx_message, KnxTunnellingAck):
            self.print_message(knx_message)
        elif isinstance(knx_message, KnxConnectionStateResponse):
            # After receiving a CONNECTIONSTATE_RESPONSE schedule the next one
            loop = asyncio.get_running_loop()
            loop.call_later(50, self.knx_keep_alive)
        elif isinstance(knx_message, KnxDisconnectRequest):
            connect_response = KnxDisconnectResponse(communication_channel=self.communication_channel)
            self.transport.sendto(connect_response.get_message())
            self.transport.close()
            if not self.future.done():
                self.future.set_result(None)
        elif isinstance(knx_message, KnxDisconnectResponse):
            self.transport.close()
            if not self.future.done():
                self.future.set_result(None)

    def print_message(self, message):
        """A generic message printing function. It defines
        a format for the monitoring modes."""
        assert isinstance(message, KnxTunnellingRequest)

        cemi = getattr(message, 'cemi', None)
        if not cemi:
            return
        tpci = getattr(cemi, 'tpci', None) or type('obj', (object,), {'tpci_type': None, 'sequence': None})
        apci = getattr(cemi, 'apci', None) or type('obj', (object,), {'apci_type': None, 'apci_data': None})

        dst_addr = "Unknown"
        if cemi.knx_destination:
            ecf = getattr(cemi, 'extended_control_field', None) or {}
            if ecf.get('address_type'):
                dst_addr = message.parse_knx_group_address(cemi.knx_destination)
            else:
                dst_addr = message.parse_knx_address(cemi.knx_destination)

        chan_id = message.communication_channel
        seq_no = message.sequence_counter
        msg_code = CEMI_PRIMITIVES.get(cemi.message_code, "Unknown")
        src_addr = message.parse_knx_address(cemi.knx_source) if cemi.knx_source else "Unknown"
        tpci_type = _CEMI_TPCI_TYPES.get(tpci.tpci_type, "None")
        tpci_seq = tpci.sequence
        apci_type = _CEMI_APCI_TYPES.get(apci.apci_type, "None")
        apci_data = apci.apci_data

        if self.group_monitor:
            output = (f"[ chan_id: {chan_id}, seq_no: {seq_no}, message_code: {msg_code}, "
                      f"source_addr: {src_addr}, dest_addr: {dst_addr}, tpci_type: {tpci_type}, "
                      f"tpci_seq: {tpci_seq}, apci_type: {apci_type}, apci_data: {apci_data} ]")
        else:
            ts_bytes = getattr(cemi, 'additional_information', {}).get('timestamp')
            timestamp = codecs.encode(ts_bytes, 'hex').decode() if ts_bytes else "None"
            raw_frame = codecs.encode(cemi.raw_frame, 'hex').decode() if cemi.raw_frame else "None"
            
            output = (f"[ chan_id: {chan_id}, seq_no: {seq_no}, message_code: {msg_code}, "
                      f"timestamp: {timestamp}, raw_frame: {raw_frame} ]")
                      
        LOGGER.info(output)