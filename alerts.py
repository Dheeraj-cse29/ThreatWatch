danger_ports = {

    21: "FTP Vulnerability Risk",
    23: "Telnet Insecure Protocol",
    445: "SMB Attack Surface",
    3389: "Remote Desktop Exposure"

}


def check_risk(port):

    if port in danger_ports:
        return danger_ports[port]

    return "Low Risk"