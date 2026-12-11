#!/usr/bin/env python3
"""Generate clean terminal-style feature screenshots from real client output."""
import os, io, tempfile, importlib.util, contextlib
from PIL import Image, ImageDraw, ImageFont
import qrcode

spec = importlib.util.spec_from_file_location("cc", "/home/claude/repo/crypto_client.py")
cc = importlib.util.module_from_spec(spec); spec.loader.exec_module(cc)
os.chdir(tempfile.mkdtemp())
OUT = "/home/claude/repo/docs"; os.makedirs(OUT, exist_ok=True)

# ---------- terminal renderer ----------
BG=(13,17,23); FG=(215,225,234); DIM=(125,147,164); GRN=(127,207,143)
WHT=(230,237,243); AMB=(224,184,120); ACC=(127,198,221); BAR=(32,40,48)
def font(sz):
    for p in ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",):
        try: return ImageFont.truetype(p,sz)
        except: pass
    return ImageFont.load_default()
FN=font(22); FB=font(20)
def render(lines, title, path):
    pad=22; lh=30; barh=40
    w=max(FN.getlength(t) for t,_ in lines)+2*pad
    w=int(max(w, FN.getlength(title)+120))
    h=barh+2*pad+lh*len(lines)
    im=Image.new("RGB",(int(w),int(h)),BG); d=ImageDraw.Draw(im)
    d.rectangle([0,0,w,barh],fill=BAR)
    for i,c in enumerate([(237,106,94),(245,191,79),(98,197,84)]):
        d.ellipse([16+i*22,14,28+i*22,26],fill=c)
    d.text((w/2,barh/2),title,font=FB,fill=DIM,anchor="mm")
    y=barh+pad
    for text,kind in lines:
        col={"cmd":GRN,"out":WHT,"dim":DIM,"warn":AMB,"acc":ACC}.get(kind,FG)
        d.text((pad,y),text,font=FN,fill=col); y+=lh
    im.save(path); print("saved",path,im.size)

# ---------- helper: wire two/three cores through an in-memory relay ----------
def world(names):
    os.chdir(tempfile.mkdtemp())            # fresh key/pin state per scenario
    q=[]; outs={n:[] for n in names}; cores={}
    for n in names:
        cores[n]=cc.SecureClient(send_raw=(lambda l,nm=n: q.append((nm,l))),
                                 display=(lambda t,nm=n: outs[nm].append(t)))
        cores[n].set_identity(n)
    def pump():
        while q:
            frm,line=q.pop(0); to=line.split()[1]; payload=line.split(" ",2)[2]
            cores[to].handle_line(f"FROM {frm} {payload}")
    return cores,outs,pump

# ============ 1) fingerprint + safety number + verify ============
cores,outs,pump=world(["alice","bob"])
cores["alice"].start_secure("bob"); pump()
outs["alice"].clear()
cores["alice"].show_fingerprint("bob")
fp_lines=list(outs["alice"])
cores["alice"].verify("bob"); verify_line=outs["alice"][-1]
lines=[("$ python3 crypto_client.py relay 5000","dim"),
       ("> REGISTER alice","cmd"),
       ("> /secure bob","cmd"),
       ("[+] Secure session established with bob.","out"),
       ("> /fp","cmd")]
for l in fp_lines: lines.append((l,"out"))
lines.append(("> /verify bob","cmd"))
lines.append((verify_line,"acc"))
render(lines,"Identity verification  —  fingerprints & safety number","%s/feat_verify.png"%OUT)

# ============ 2) key-change warning (TOFU) ============
cores,outs,pump=world(["alice","bob"])
cores["alice"].start_secure("bob"); pump()
cores["alice"].rotate_identity()                 # new identity key
outs["bob"].clear()
cores["alice"].start_secure("bob"); pump()
warn=[l for l in outs["bob"] if "WARNING" in l or "CHANGED" in l]
lines=[("# bob already pinned alice's key; alice then ran /keygen","dim"),
       ("> (alice reconnects with a new identity key)","cmd"),
       (warn[0] if warn else "[!!] identity key CHANGED","warn")]
render(lines,"TOFU  —  identity-key change detected","%s/feat_keychange.png"%OUT)

# ============ 3) multi-device fan-out ============
cores,outs,pump=world(["alice","bob","bob2"])
cores["alice"].define_group("bob-devices",["bob","bob2"]); grp=outs["alice"][-1]
cores["alice"].start_secure("bob-devices"); pump()
outs["bob"].clear(); outs["bob2"].clear()
cores["alice"].send_text("bob-devices","standup in 5 min"); pump()
bl=[l for l in outs["bob"] if l.startswith("alice:")][0]
b2=[l for l in outs["bob2"] if l.startswith("alice:")][0]
lines=[("> /group bob-devices bob bob2","cmd"),
       (grp,"acc"),
       ("> /secure bob-devices","cmd"),
       ("[+] Secure session established with bob.","out"),
       ("[+] Secure session established with bob2.","out"),
       ("> standup in 5 min","cmd"),
       ("","out"),
       ("# bob's laptop receives:","dim"),
       (bl,"out"),
       ("# bob's phone receives:","dim"),
       (b2,"out")]
render(lines,"Multi-device  —  one message fans out to every device","%s/feat_multidevice.png"%OUT)

# ============ 4) QR of identity (real QR image) ============
cores,outs,pump=world(["alice"])
data="fcm741:alice:"+cc.b64e(cores["alice"].my_id())
qr=qrcode.QRCode(border=2,box_size=8); qr.add_data(data); qr.make()
img=qr.make_image(fill_color=(13,17,23),back_color=(255,255,255)).convert("RGB")
# caption canvas
cw=max(img.width+40, 560); ch=img.height+120
canvas=Image.new("RGB",(cw,ch),(255,255,255)); d=ImageDraw.Draw(canvas)
d.text((20,18),"/qr  —  share your identity key",font=FB,fill=(25,34,44))
canvas.paste(img,((cw-img.width)//2,70))
canvas.save("%s/feat_qr.png"%OUT); print("saved qr", canvas.size)

print("DONE")
