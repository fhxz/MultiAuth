from pathlib import Path
import sys, tempfile, subprocess
out=Path(__file__).resolve().parent
sys.path.insert(0,str(out.parents[1]))
import compare as c
b,net=c.bench,c.net
bins=b.build()
runs,samples,links,summary=[],[],[],[]
with tempfile.TemporaryDirectory() as certs:
    subprocess.run(["bash",b.ROOT.parent/"mpcauth/scripts/generate_paper_auth_test_certs.sh",certs,"10"],check=True)
    endpoints=net.configure(None,10)
    for n in range(3,11):
        t=n//2+1
        case=dict(scheme="multiauth",t=t,n=n,network="mpcauth",tls=True)
        for run in range(1,6):
            before=net.queue_bytes()
            logs=b.execute(bins,128,t,n,12,180,endpoints,dict(MULTIAUTH_COMPARE="multiauth",MULTIAUTH_CERT_DIR=certs))
            reg,rounds=c.collect(logs,case,run,12,2)
            for (src,dst),size in net.verify_queues(before,net.queue_bytes(),n,t).items():
                links.append(dict(**case,run=run,src=src,dst=dst,wire_bytes=size))
            runs.append(reg)
            samples.extend(rounds)
        stats=list(c.summarize(case,runs[-5:],samples[-60:]))
        summary.extend(stats)
        print(n,t,stats[0]["user_wait_ms"],flush=True)
        b.write_csv(out/f"n{n}.csv",samples[-60:])
for name,rows in [('runs',runs),('samples',samples),('links',links),('summary',summary)]:
    b.write_csv(out/(name+'.csv'),rows)
c.export_medians(out/'medians.csv',summary)
