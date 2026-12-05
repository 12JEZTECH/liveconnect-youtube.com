"""Local-only LiveConnect camera gateway. Camera credentials stay in local environment."""
import os, time, threading, secrets, hmac, logging
from datetime import timedelta
import cv2
import numpy as np
from fastapi import FastAPI, Depends, HTTPException, Header
from pydantic import BaseModel, Field
from ultralytics import YOLO
from onvif import ONVIFCamera
import zmq

app = FastAPI(title="LiveConnect local subject tracker")
log = logging.getLogger(__name__)
TOKEN = os.environ.get("TRACKER_TOKEN", "")
workers = {}
lock = threading.Lock()

def auth(authorization: str = Header(default="")):
    if len(TOKEN) < 32 or not hmac.compare_digest(authorization.encode(), ("Bearer "+TOKEN).encode()):
        raise HTTPException(401, "Unauthorized")

class PID:
    def __init__(self, kp, ki, kd, deadband=.035):
        self.kp, self.ki, self.kd, self.deadband = kp, ki, kd, deadband
        self.reset()
    def reset(self):
        self.i = self.prev = 0.
        self.t = time.monotonic()
    def compute(self, error):
        now = time.monotonic()
        dt = max(.02, min(.3, now-self.t))
        self.t = now
        if abs(error) < self.deadband:
            self.i *= .8
            self.prev = error
            return 0.
        self.i = float(np.clip(self.i+error*dt,-.5,.5))
        d = (error-self.prev)/dt
        self.prev = error
        return float(np.clip(self.kp*error+self.ki*self.i+self.kd*d,-.45,.45))

class Config(BaseModel):
    camera_id: str = Field(pattern=r"^[A-Za-z0-9_]{1,32}$")
    mode: str = Field(pattern=r"^(ONVIF_PTZ|FFMPEG_EPTZ)$")
    target_subject_ratio: float = Field(default=.42, ge=.2, le=.8)

class Target(BaseModel):
    track_id: int | None = None
    enabled: bool = True

class Worker(threading.Thread):
    def __init__(self, cfg):
        super().__init__(daemon=True)
        self.cfg = cfg
        self.quit = threading.Event()
        self.enabled = True
        self.target = None
        self.tracks = {}
        self.status = "starting"
        self.pid = [PID(.85,.05,.18),PID(.75,.04,.15),PID(.6,.02,.1)]
        self.ptz = self.profile = self.sock = self.ctx = None
        self.cx = self.cy = .5
        self.zoom = 1.
        self.prefix = "CAM_"+cfg.camera_id.upper()+"_"
    def env(self, key, default=""):
        return os.environ.get(self.prefix+key, default)
    def stop_ptz(self):
        if self.ptz:
            try: self.ptz.Stop({"ProfileToken":self.profile,"PanTilt":True,"Zoom":True})
            except Exception: pass
    def connect_actuator(self):
        if self.cfg.mode == "ONVIF_PTZ":
            cam = ONVIFCamera(self.env("HOST"),int(self.env("PORT","80")),self.env("USER"),self.env("PASSWORD"))
            self.profile = cam.create_media_service().GetProfiles()[0].token
            self.ptz = cam.create_ptz_service()
        else:
            self.ctx = zmq.Context()
    def command(self, p,t,z):
        if self.ptz:
            if not any((p,t,z)):
                self.stop_ptz()
                return
            self.ptz.ContinuousMove({"ProfileToken":self.profile,"Velocity":{"PanTilt":{"x":p,"y":t},"Zoom":{"x":z}},"Timeout":timedelta(seconds=1)})
        else:
            self.cx = float(np.clip(self.cx+p*.04,0,1))
            self.cy = float(np.clip(self.cy-t*.04,0,1))
            self.zoom = float(np.clip(self.zoom+z*.03,1,3))
            sw,sh = int(self.env("WIDTH","3840")),int(self.env("HEIGHT","2160"))
            w = int(min(sw,sh*16/9)/self.zoom)//2*2
            h = int(w*9/16)//2*2
            x = int(np.clip(self.cx*sw-w/2,0,sw-w))//2*2
            y = int(np.clip(self.cy*sh-h/2,0,sh-h))//2*2
            for key,val in (("w",w),("h",h),("x",x),("y",y)):
                sock = self.ctx.socket(zmq.REQ)
                sock.setsockopt(zmq.LINGER,0)
                sock.setsockopt(zmq.RCVTIMEO,100)
                sock.setsockopt(zmq.SNDTIMEO,100)
                try:
                    sock.connect(self.env("ZMQ","tcp://127.0.0.1:5555"))
                    sock.send_string(f'{self.env("FILTER","crop@cam1")} {key} {val}')
                    if not sock.recv_string().startswith("0 "): raise RuntimeError("Crop command rejected")
                finally: sock.close()
    def run(self):
        cap = None
        try:
            model = YOLO(os.environ.get("TRACKER_MODEL","yolo11n.pt"))
            self.connect_actuator()
            while not self.quit.is_set():
                if not self.enabled:
                    self.stop_ptz()
                    self.tracks = {}
                    self.status = "paused"
                    self.quit.wait(.2)
                    continue
                if cap is None:
                    cap = cv2.VideoCapture(self.env("RTSP"),cv2.CAP_FFMPEG,[cv2.CAP_PROP_OPEN_TIMEOUT_MSEC,5000,cv2.CAP_PROP_READ_TIMEOUT_MSEC,3000])
                ok, frame = cap.read()
                if not ok:
                    self.stop_ptz()
                    self.tracks = {}
                    self.status = "reconnecting"
                    cap.release()
                    cap = None
                    for p in self.pid: p.reset()
                    self.quit.wait(2)
                    continue
                start = time.monotonic()
                boxes = model.track(frame,persist=True,tracker="bytetrack.yaml",classes=[0],conf=.45,verbose=False)[0].boxes
                tracks = {} if boxes is None or boxes.id is None else {int(i):b.tolist() for i,b in zip(boxes.id.int().cpu().numpy(),boxes.xyxyn.cpu().numpy())}
                self.tracks = tracks
                target = self.target
                if target is None and tracks: target = max(tracks,key=lambda i:(tracks[i][2]-tracks[i][0])*(tracks[i][3]-tracks[i][1]))
                if target not in tracks or not self.enabled or self.quit.is_set():
                    self.stop_ptz()
                    for p in self.pid: p.reset()
                    self.status = "subject lost"
                else:
                    x1,y1,x2,y2 = tracks[target]
                    errors = ((x1+x2)/2-.5,.5-((y1+y2)/2-.10),self.cfg.target_subject_ratio-(y2-y1))
                    self.command(*(p.compute(e) for p,e in zip(self.pid,errors)))
                    self.status = "tracking"
                self.quit.wait(max(0,1/15-(time.monotonic()-start)))
        except Exception:
            self.status = "error; check local configuration"
            log.error("Tracker failed for %s",self.cfg.camera_id)
        finally:
            self.stop_ptz()
            if cap is not None: cap.release()
            if self.ctx: self.ctx.term()

@app.post("/trackers/start",dependencies=[Depends(auth)])
def start(cfg: Config):
    with lock:
        old = workers.get(cfg.camera_id)
        if old and old.is_alive(): raise HTTPException(409,"Tracker already running")
        if sum(w.is_alive() for w in workers.values())>=4: raise HTTPException(409,"Maximum four trackers")
        if not os.environ.get("CAM_"+cfg.camera_id.upper()+"_RTSP"): raise HTTPException(400,"Configure local RTSP source first")
        w = Worker(cfg)
        workers[cfg.camera_id] = w
        w.start()
    return {"status":"starting"}

@app.get("/trackers",dependencies=[Depends(auth)])
def status():
    with lock: return {k:{"status":w.status,"tracks":w.tracks,"enabled":w.enabled} for k,w in workers.items()}

@app.post("/trackers/{camera_id}/target",dependencies=[Depends(auth)])
def target(camera_id:str,req:Target):
    with lock:
        w=workers.get(camera_id)
        if not w or not w.is_alive(): raise HTTPException(404,"Tracker unavailable")
        w.target,w.enabled=req.track_id,req.enabled
    return {"ok":True}

@app.post("/trackers/{camera_id}/stop",dependencies=[Depends(auth)])
def stop(camera_id:str):
    with lock:
        w=workers.get(camera_id)
        if not w: raise HTTPException(404,"Tracker unavailable")
        w.quit.set()
    return {"status":"stopping"}

@app.on_event("shutdown")
def shutdown():
    for w in workers.values(): w.quit.set()
    for w in workers.values(): w.join(timeout=6)

if __name__ == "__main__":
    import uvicorn
    if len(TOKEN)<32: raise SystemExit("Set TRACKER_TOKEN to a random secret of at least 32 characters")
    uvicorn.run(app,host="127.0.0.1",port=8765)
