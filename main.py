from capture.sniffer  import start_capture

if __name__=="__main__" :
    interface=input("enter the network interface :")
    start_capture(interface)