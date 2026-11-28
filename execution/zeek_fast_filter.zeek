# zeek_fast_filter.zeek
# High-speed alert & anomaly detection for large PCAPs

@load base/frameworks/notice
@load base/protocols/conn
@load policy/tuning/json-logs

# Filter out normal benign connections (SF = normal handshake & clean termination)
# so conn.log only records anomalous flows (S0, REJ, RST, scans, etc.)
hook Conn::log_policy(rec: Conn::Info, id: Log::ID, filter: Log::Filter)
{
    if ( rec?$conn_state && rec$conn_state == "SF" )
        break;
}
