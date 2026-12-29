"""VibeSecOps-style Keylogger Detection interface."""
import json,tkinter as tk
from tkinter import messagebox,scrolledtext
import keylogger_detector as engine
BG="#111827"; PANEL="#1f2937"; ACCENT="#22d3c5"; TEXT="#f8fafc"; MUTED="#9ca3af"
def main():
 root=tk.Tk(); root.title("Keylogger Detection | Security review"); root.geometry("900x620"); root.configure(bg=BG)
 tk.Label(root,text="Keylogger Detection",font=("Segoe UI",22,"bold"),fg=TEXT,bg=BG).pack(anchor="w",padx=24,pady=(22,2))
 tk.Label(root,text="Read-only endpoint indicator review",font=("Segoe UI",11),fg=MUTED,bg=BG).pack(anchor="w",padx=25,pady=(0,18))
 out=scrolledtext.ScrolledText(root,bg=PANEL,fg=TEXT,insertbackground=TEXT,relief="flat",font=("Consolas",10)); out.pack(fill="both",expand=True,padx=24,pady=(0,24))
 def run():
  try: out.delete("1.0","end"); out.insert("end",json.dumps(engine.build_report(),indent=2))
  except Exception as exc: messagebox.showerror("Review failed",str(exc))
 tk.Button(root,text="Review this machine",command=run,bg=ACCENT,fg="#062b2b",relief="flat",font=("Segoe UI",11,"bold")).pack(pady=(0,18),ipadx=14,ipady=8)
 root.mainloop()
if __name__=="__main__": main()
