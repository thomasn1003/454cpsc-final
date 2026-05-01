import json
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet

class ZeroTrustController(app_manager.RyuApp):
    # Use OpenFlow 1.3
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(ZeroTrustController, self).__init__(*args, **kwargs)
        # Load rules
        self.policy = self.load_policy()

    def load_policy(self):
        """Loads rules from JSON file"""
        try:
            with open('policy.json', 'r') as f:
                data = json.load(f)
                rules = data['rules']
                self.logger.info("Policy Loaded (%d rules) ---", len(rules))
                return rules
        except Exception as e:
            self.logger.error("ERROR: policy.json missing or broken: %s", e)
            return []

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """Send unknown packets to the Brain."""
        datapath = ev.msg.datapath
        parser = datapath.ofproto_parser
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(datapath.ofproto.OFPP_CONTROLLER,
                                          datapath.ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions):
        """Instructs the hardware switch to remember a verified path."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                               match=match, instructions=inst)
        # Adding timeouts so network must reverify host and policy compliance
        mod = parser.OFPFlowMod(
            datapath =datapath,
            priority=priority,
            match=match,
            instructions = inst,
            idle_timeout=600,   #10 minutes timeout if no data is sent
            hard_timeout=3600   # 1 hour timeout
        )
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        """Evaluates every new connection against the Zero Trust Policy."""
        msg = ev.msg
        datapath = msg.datapath
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        src, dst = eth.src, eth.dst

        # Allow ARP packets (0x0806) so hosts can resolve IP addresses.
        if eth.ethertype == 0x0806:
            actions = [parser.OFPActionOutput(datapath.ofproto.OFPP_FLOOD)]
            out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                      in_port=in_port, actions=actions, data=msg.data)
            datapath.send_msg(out)
            return

        is_allowed = any(r['src'] == src and r['dst'] == dst for r in self.policy)

        if is_allowed:
            self.logger.info("POLICY MATCH: %s -> %s [ALLOW]", src, dst)
            actions = [parser.OFPActionOutput(datapath.ofproto.OFPP_FLOOD)]
            match = parser.OFPMatch(eth_src=src, eth_dst=dst)
            self.add_flow(datapath, 10, match, actions)
            out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                      in_port=in_port, actions=actions, data=msg.data)
            datapath.send_msg(out)
        else:
            self.logger.info("ZERO TRUST VIOLATION: %s -> %s [BLOCK]", src, dst)