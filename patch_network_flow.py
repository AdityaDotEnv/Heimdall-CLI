import re

with open("src/models/network_flow.py", "r") as f:
    content = f.read()

new_fields = """
    # IAT
    fwd_iat_mean: float = 0.0
    fwd_iat_std: float = 0.0
    fwd_iat_max: float = 0.0
    fwd_iat_min: float = 0.0
    bwd_iat_mean: float = 0.0
    bwd_iat_std: float = 0.0
    bwd_iat_max: float = 0.0
    bwd_iat_min: float = 0.0
    
    # Subflow
    subflow_fwd_packets: int = 0
    subflow_fwd_bytes: int = 0
    subflow_bwd_packets: int = 0
    subflow_bwd_bytes: int = 0
    
    # Bulk Rate
    fwd_avg_bytes_bulk: float = 0.0
    fwd_avg_packets_bulk: float = 0.0
    fwd_avg_bulk_rate: float = 0.0
    bwd_avg_bytes_bulk: float = 0.0
    bwd_avg_packets_bulk: float = 0.0
    bwd_avg_bulk_rate: float = 0.0
    
    # Window size
    init_win_bytes_fwd: int = 0
    init_win_bytes_bwd: int = 0
    
    # Active / Idle
    active_mean: float = 0.0
    active_std: float = 0.0
    active_max: float = 0.0
    active_min: float = 0.0
    idle_mean: float = 0.0
    idle_std: float = 0.0
    idle_max: float = 0.0
    idle_min: float = 0.0
"""

content = content.replace("    urg_count: int = 0\n", "    urg_count: int = 0\n" + new_fields)

new_dict = """        return {
            " Destination Port": float(self.dst_port),
            " Flow Duration": duration_micros,
            " Total Fwd Packets": float(self.fwd_packet_count),
            " Total Backward Packets": float(self.bwd_packet_count),
            "Total Length of Fwd Packets": float(self.fwd_byte_count),
            " Total Length of Bwd Packets": float(self.bwd_byte_count),
            " Flow Packets/s": (self.total_packets / self.duration) if self.duration > 0 else 0.0,
            " Flow Bytes/s": (self.total_bytes / self.duration) if self.duration > 0 else 0.0,
            " SYN Flag Count": float(self.syn_count),
            " ACK Flag Count": float(self.ack_count),
            " FIN Flag Count": float(self.fin_count),
            " RST Flag Count": float(self.rst_count),
            " PSH Flag Count": float(self.psh_count),
            " URG Flag Count": float(self.urg_count),
            
            " Fwd IAT Mean": float(self.fwd_iat_mean),
            " Fwd IAT Std": float(self.fwd_iat_std),
            " Fwd IAT Max": float(self.fwd_iat_max),
            " Fwd IAT Min": float(self.fwd_iat_min),
            " Bwd IAT Mean": float(self.bwd_iat_mean),
            " Bwd IAT Std": float(self.bwd_iat_std),
            " Bwd IAT Max": float(self.bwd_iat_max),
            " Bwd IAT Min": float(self.bwd_iat_min),
            
            "Subflow Fwd Packets": float(self.subflow_fwd_packets),
            " Subflow Fwd Bytes": float(self.subflow_fwd_bytes),
            " Subflow Bwd Packets": float(self.subflow_bwd_packets),
            " Subflow Bwd Bytes": float(self.subflow_bwd_bytes),
            
            "Fwd Avg Bytes/Bulk": float(self.fwd_avg_bytes_bulk),
            " Fwd Avg Packets/Bulk": float(self.fwd_avg_packets_bulk),
            " Fwd Avg Bulk Rate": float(self.fwd_avg_bulk_rate),
            " Bwd Avg Bytes/Bulk": float(self.bwd_avg_bytes_bulk),
            " Bwd Avg Packets/Bulk": float(self.bwd_avg_packets_bulk),
            "Bwd Avg Bulk Rate": float(self.bwd_avg_bulk_rate),
            
            "Init_Win_bytes_forward": float(self.init_win_bytes_fwd),
            " Init_Win_bytes_backward": float(self.init_win_bytes_bwd),
            
            "Active Mean": float(self.active_mean),
            " Active Std": float(self.active_std),
            " Active Max": float(self.active_max),
            " Active Min": float(self.active_min),
            "Idle Mean": float(self.idle_mean),
            " Idle Std": float(self.idle_std),
            " Idle Max": float(self.idle_max),
            " Idle Min": float(self.idle_min),
        }"""

content = re.sub(r'        return \{.*?\n        \}', new_dict, content, flags=re.DOTALL)

with open("src/models/network_flow.py", "w") as f:
    f.write(content)
