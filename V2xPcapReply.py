import asyncio
import time
import sys
from threading import Thread, Event
from queue import Queue, Empty

from typeguard import typechecked
import asn1tools
import pyshark
from pyshark.packet import packet as pyshark_packet

from pyv2x.etsi import ETSI, V2xTMsg
from pyv2x.v2x_cam import CAM
from pyv2x.v2x_denm import DENM

PATH_PCAP = "./20250724_test.pcap"
CAM_FILES = ["./asn/cam/CAM-PDU-Descriptions.asn", "./asn/cam/cdd/ITS-Container.asn"]
DENM_FILES = ["./asn/denm/DENM-PDU-Descriptions.asn","./asn/denm/cdd/ITS-Container.asn"]

# inserisci un valore in SOURCE_REQUESTED per leggere i pacchetti dal pcap relativi a un'unica sorgente, altrimenti lascia None
# SOURCE_REQUESTED = None
SOURCE_REQUESTED = '78:5e:e8:50:0b:21'

OTHER_DF = "" if SOURCE_REQUESTED == None else f" && wlan.sa == {SOURCE_REQUESTED}"

REQUIRED = ["pcap_path", "camasn", "denmasn"]

@typechecked
class V2xPcapReply:

    def __init__(self, **kwargs):
        if not REQUIRED[0] in kwargs: self._path_pcap = PATH_PCAP
        if not REQUIRED[1] in kwargs: self._camasn = CAM_FILES
        if not REQUIRED[2] in kwargs: self._denmasn = DENM_FILES 
    
        self.__dict__.update(kwargs)
        
        self._cparser = asn1tools.compile_files(self._camasn)
        if not isinstance(self._cparser, asn1tools.compiler.Specification):
            raise Exception("cparser not created")
        
        self._dparser = asn1tools.compile_files(self._denmasn)        
        if not isinstance(self._dparser, asn1tools.compiler.Specification):
            raise Exception("dparser not created")

        # maxsize = 0 -> unlimited queue
        self._queue: Queue = Queue(maxsize=0)

        self._stop_evt = Event()
        self._restart_evt = Event()
        
        self._reader_thr: Thread | None = None

        self._loop: asyncio.AbstractEventLoop | None = None
        self._cap: pyshark.FileCapture | None = None

        self.display_filter = kwargs.get("display_filter", "its" + OTHER_DF)


    def start(self, daemon: bool = True) -> None:
        if self._reader_thr and self._reader_thr.is_alive():
            print("[V2xPcapReply] already running...")
            return
        self._stop_evt.clear()
        self._reader_thr = Thread(target=self._run_reader, name="V2xPcapReply", daemon=daemon)
        self._reader_thr.start()
        print("[V2xPcapReply] started...")

    def restart(self, clear_queue: bool = True) -> None:
        print("[V2xPcapReply] restarting...")
        self._restart_evt.set()
        self.stop()
        if clear_queue:
            with self._queue.mutex:
                self._queue.queue.clear()
                
        time.sleep(0.5)
        self.start()

    def stop(self) -> None:
        print("[V2xPcapReply] stopping...")
        self._stop_evt.set()
        try:
            if self._cap is not None:
                self._cap.close()
        except Exception:
            pass
        try:
            if self._loop is not None and self._loop.is_running():
                
                self._loop.call_soon_threadsafe(self._loop.stop)
        except Exception:
            pass

    def join(self, timeout: float | None = None) -> None:
        if self._reader_thr:
            self._reader_thr.join(timeout=timeout)

    def len_queue(self) -> int:
        return self._queue.qsize()

    def get_nowait(self) -> pyshark_packet.Packet | object | None:
        try:
            return self._queue.get_nowait()
        except Empty:
            return None

    def get_timeout(self, timeout: float | None = None):
        return self._queue.get(timeout=timeout)

    def consume(self, timeout: float | None = None):
        while not self._stop_evt.is_set() or not self._queue.empty():
            try:
                item = self._queue.get(timeout=timeout)
                yield item
            except Empty:
                if self._stop_evt.is_set():
                    break
                continue

    def _cleanup(self):
        try:
            if self._cap:
                self._cap.close()
        except Exception:
            pass
        try:
            if self._loop:
                self._loop.close()
        except Exception:
            pass
        print("[V2xPcapReply] cleaned up")


    def _run_reader(self):
        
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)

        try:
            self._cap = pyshark.FileCapture(
                self._path_pcap,
                eventloop=self._loop,
                display_filter=self.display_filter,
                keep_packets=False,   # evitare accumulo di pacchetti in RAM
            )
            self._cap.set_debug()
        except Exception as e:
            print(f"[V2xPcapReply] error opening pcap: {e}", file=sys.stderr)
            return
        

        print(f"[V2xPcapReply] reading from {self._path_pcap}...")

        try:
            for pkt in self._cap:
                if self._stop_evt.is_set():
                    print("[V2xPcapReply] stop signal received")
                    break

                msg = None
                try:
                    nh = ETSI.get_message_id(pkt)
                    # print(pkt)
                    match nh:
                        case V2xTMsg.ETSI_CAM:
                            msg = ETSI.format_msg(self._cparser, CAM, **dict(CAM(flat=pkt)))
                        case V2xTMsg.ETSI_DENM:
                            continue
                            msg = ETSI.format_msg(self._dparser, DENM, **dict(DENM(flat=pkt)))
                        case _:
                            continue
                except Exception as e:
                    print(f"[V2xPcapReply] parse error: {e}", file=sys.stderr)
                    continue

                if msg is not None:
                    self._queue.put(msg)

                time.sleep(0.01)
        
        except pyshark.capture.capture.TSharkCrashException as e:
            print(f"[V2xPcapReply] TShark crash: {e}", file=sys.stderr)
        except Exception as e:
            print(f"[V2xPcapReply] read loop error: {e}", file=sys.stderr)
        finally:
            self._cleanup()
            if self._restart_evt.is_set():
                print("[V2xPcapReply] auto-restarting after cleanup...")
                self._restart_evt.clear()
                time.sleep(1.0)
                self.start()

# rep = V2xPcapReply()
# rep.start()
# time.sleep(1.0)
# rep.stop()
