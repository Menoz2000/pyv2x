#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import asyncio
import time
import sys
from threading import Thread, Event
from queue import Queue, Empty

from typeguard import typechecked
import asn1tools
import pyshark
from pyshark.packet import packet as pyshark_packet

# I tuoi moduli/definizioni
from pyv2x.etsi import ETSI, V2xTMsg
from pyv2x.v2x_cam import CAM
from pyv2x.v2x_denm import DENM

PATH_PCAP = "./20250724_test.pcap"
CAM_FILES = ["./asn/cam/CAM-PDU-Descriptions.asn", "./asn/cam/cdd/ITS-Container.asn"]
DENM_FILES = ["./asn/denm/DENM-PDU-Descriptions.asn","./asn/denm/cdd/ITS-Container.asn"]

REQUIRED = ["pcap_path", "camasn", "denmasn"]

@typechecked
class V2xPcapReply:

    def __init__(self, **kwargs):
        # parametri attesi
        if not all(k in kwargs for k in REQUIRED):
            self._path_pcap = PATH_PCAP
            self.cparser = asn1tools.compile_files(CAM_FILES)
            self.dparser = asn1tools.compile_files(DENM_FILES)   
        else:
            self.__dict__.update(kwargs)
            self.cparser = asn1tools.compile_files(self.camasn)
            self.dparser = asn1tools.compile_files(self.denmasn)        

        if not isinstance(self.cparser, asn1tools.compiler.Specification):
            raise Exception("cparser not created")

        if not isinstance(self.dparser, asn1tools.compiler.Specification):
            raise Exception("dparser not created")

        # maxsize = 0 -> unlimited queue
        self._queue: Queue = Queue(maxsize=0)

        self._stop_evt = Event()
        self._restart_evt = Event()
        
        self._reader_thr: Thread | None = None

        self._loop: asyncio.AbstractEventLoop | None = None
        self._cap: pyshark.FileCapture | None = None

        # CAM: btp.type==2 ; DENM: btp.type==3
        self.display_filter = kwargs.get("display_filter", "(btp.type == 2) || (btp.type == 3)")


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

    def queue_is_empty(self) -> bool:
        return self._queue.empty()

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
                    match nh:
                        case V2xTMsg.ETSI_CAM:
                            msg = ETSI.format_msg(self.cparser, CAM, **dict(CAM(flat=pkt)))
                        case V2xTMsg.ETSI_DENM:
                            continue
                            msg = ETSI.format_msg(self.dparser, DENM, **dict(DENM(flat=pkt)))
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