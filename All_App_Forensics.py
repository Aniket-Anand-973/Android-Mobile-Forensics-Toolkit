"""Authorized Android logical acquisition; Python 3, ADB, optional openpyxl."""
import argparse, csv, hashlib, shutil, subprocess, datetime, pathlib, re, sys

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--apk-hashes', action='store_true', help='Hash accessible installed APKs on device'); p.add_argument('--adb', default='adb'); p.add_argument('--serial'); p.add_argument('--storage', action='store_true', help='Collect shared-storage file paths and metadata'); p.add_argument('--logs', action='store_true', help='Collect accessible logcat (may contain private information)'); p.add_argument('--output', default=str(pathlib.Path.home())); a=p.parse_args()
    adb=shutil.which(a.adb)
    if not adb: sys.exit('ADB not found. Install platform-tools or use --adb with the full adb.exe path.')
    devices=subprocess.run([adb,'devices'],capture_output=True,text=True,timeout=30,check=True).stdout
    ready=[line.split()[0] for line in devices.splitlines() if len(line.split())>=2 and line.split()[1]=='device']
    if a.serial: ready=[s for s in ready if s==a.serial]
    if len(ready)!=1: sys.exit('Connect and authorize exactly one device, or specify --serial.\n'+devices)
    serial=ready[0]; base=[adb,'-s',serial]; out=pathlib.Path(a.output)/('Mobile_Forensics_'+datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f')); out.mkdir(parents=True); raw=out/'Raw'; raw.mkdir(); errors=[]; manifest=[]; tables={}
    def collect(name,args,timeout=90):
        print('Collecting:',name,flush=True); start=datetime.datetime.now(datetime.timezone.utc).isoformat(); data=b''; err=b''; status='OK'
        try:
            r=subprocess.run(base+args,capture_output=True,timeout=timeout); data=r.stdout; err=r.stderr
            if r.returncode: status='Exit '+str(r.returncode)
            elif err: status='Review stderr'
            elif not data.strip(): status='Empty output'
        except subprocess.TimeoutExpired as e: data=e.stdout or b''; err=e.stderr or b''; status='Timeout (partial output)'
        except OSError as e: status=str(e)
        (raw/(name+'.txt')).write_bytes(data); (raw/(name+'.stderr.txt')).write_bytes(err)
        manifest.append([name,repr(base+args),start,datetime.datetime.now(datetime.timezone.utc).isoformat(),status])
        if status!='OK': errors.append([name,status,err.decode('utf-8','replace')[:2000]])
        return data.decode('utf-8','replace')
    def shell(name,*args,timeout=90): return collect(name,['shell',*args],timeout)
    props=shell('System_Properties','getprop'); tables['Device_Information']=[['Property','Value']]+[list(m.groups()) for m in re.finditer(r'^\[([^\]]+)\]: \[(.*)\]$',props.replace('\r',''),re.M)]
    packages=shell('Packages','pm','list','packages','-f','-i','-U'); third=shell('Third_Party_Packages','pm','list','packages','-3'); allpk=shell('All_Packages','pm','list','packages'); disabled=shell('Disabled_Packages','pm','list','packages','-d'); names=sorted({l[8:].strip() for l in allpk.splitlines()+disabled.splitlines() if re.fullmatch(r'package:[\w.]+',l.strip())}); tables['Installed_Applications']=[['Raw package record']]+[[l] for l in packages.splitlines() if l.startswith('package:')]
    tables['Application_Permissions']=[['Package','Permission','Granted']]; tables['Application_Details']=[['Package','Field','Value']]; tables['Indicators']=[['Package or scope','Indicator','Interpretation']]
    sensitive={'READ_SMS','RECEIVE_SMS','READ_CALL_LOG','RECORD_AUDIO','CAMERA','ACCESS_FINE_LOCATION','READ_CONTACTS','SYSTEM_ALERT_WINDOW','REQUEST_INSTALL_PACKAGES','MANAGE_EXTERNAL_STORAGE'}
    tables['APK_Hashes']=[['Package','APK path','SHA256 output']]; tables['App_Inventory']=[['Package','Third party','Disabled']]; tables['Requested_Permissions']=[['Package','Permission']];
    for i,name in enumerate(names):
        tables['App_Inventory'].append([name, 'package:'+name in third.splitlines(), 'package:'+name in disabled.splitlines()])
        print(f'App {i+1}/{len(names)}: {name}',flush=True)
        if a.apk_hashes:
            paths=shell('APK_paths_'+name,'pm','path',name)
            for j,line in enumerate(paths.splitlines()):
                path=line.removeprefix('package:').strip()
                if line.startswith('package:') and re.fullmatch(r'/[A-Za-z0-9_./=+~-]+\.apk',path):
                    digest=shell(f'APK_hash_{name}_{j}','sha256sum',path,timeout=120)
                    tables['APK_Hashes'].append([name,path,digest.strip()])
        info=shell('App_'+name,'dumpsys','package',name)
        requested=False
        for line in info.splitlines():
            if line.strip()=='requested permissions:': requested=True; continue
            if requested:
                if re.fullmatch(r'[\w.]+',line.strip()): tables['Requested_Permissions'].append([name,line.strip()])
                else: requested=False
            m=re.search(r'(android\.permission\.[\w]+): granted=(true|false)',line)
            if m:
                perm,granted=m.groups(); tables['Application_Permissions'].append([name,perm,granted]);
                if granted=='true' and perm.rsplit('.',1)[-1] in sensitive: tables['Indicators'].append([name,perm,'Granted sensitive permission; review purpose, not proof of malware'])
            m=re.match(r'\s*(versionName|versionCode|firstInstallTime|lastUpdateTime|installerPackageName)=(.*)',line)
            if m: tables['Application_Details'].append([name,*m.groups()])
    commands={'App_Ops':['dumpsys','appops'],'Scheduled_Jobs':['dumpsys','jobscheduler'],'Network_Stats':['dumpsys','netstats'],'Usage_Stats':['dumpsys','usagestats'],'Memory_Stats':['dumpsys','meminfo'],'Running_Processes':['ps','-A'],'Running_Services':['dumpsys','activity','services'],'Device_Admin':['dumpsys','device_policy'],'Accessibility':['settings','get','secure','enabled_accessibility_services'],'Notification_Listeners':['settings','get','secure','enabled_notification_listeners'],'Network_Interfaces':['ip','addr'],'Network_Routes':['ip','route'],'Network_Connections':['ss','-tun'],'Battery':['dumpsys','battery'],'Storage':['df','-h'],'Root_Indicators':['id'],'Root_Binary':['which','su'],'Device_Time':['date'],'Boot_State':['getprop','ro.boot.verifiedbootstate']}
    for name,args in commands.items():
        result=shell(name,*args); tables[name]=[['Raw output']]+[[line] for line in result.splitlines()]
        if name in ('Accessibility','Notification_Listeners') and result.strip() not in ('','null'): tables['Indicators'].append(['Device',name,'Enabled entries present; review raw report'])
        if name=='Root_Binary' and result.strip().startswith('/'): tables['Indicators'].append(['Device','su path present','Possible rooting indicator; not proof'])
    # Mandatory call-log acquisition attempt; preserve raw output and errors.
    calls=shell('Call_History_Raw','content','query','--uri','content://call_log/calls','--projection','_id:number:name:date:duration:type',timeout=180)
    fields=['_id','number','name','date','duration','type']
    tables['Call_History']=[fields+['Call_Date_IST','Call_Type']]
    for line in calls.splitlines():
        if not line.startswith('Row:'): continue
        matches=list(re.finditer(r'(?:^Row: \d+ |, )(_id|number|name|date|duration|type)=',line))
        record={m.group(1):line[m.end():matches[i+1].start() if i+1<len(matches) else len(line)] for i,m in enumerate(matches)}
        stamp=''
        try: stamp=datetime.datetime.fromtimestamp(int(record.get('date',''))/1000,datetime.timezone(datetime.timedelta(hours=5,minutes=30))).isoformat()
        except (ValueError,OverflowError,OSError): pass
        tables['Call_History'].append([record.get(k,'') for k in fields]+[stamp,{'1':'Incoming','2':'Outgoing','3':'Missed','4':'Voicemail','5':'Rejected','6':'Blocked','7':'Answered externally'}.get(record.get('type'),'Unknown')])
    if len(tables['Call_History'])==1:
        errors.append(['Call_History','No records parsed','Review raw output: empty log, permission denial or unsupported format'])
    if a.logs: collect('System_Logs',['logcat','-d','-v','threadtime'],120)
    if a.storage: shell('File_Metadata','find','/sdcard/','-type','f','-exec','stat','-c','%s|%Y|%n','{}','\\;',timeout=300)
    tables['Collection_Manifest']=[['Module','Command','Start UTC','End UTC','Status']]+manifest; tables['Errors']=[['Module','Status','Detail']]+errors
    tables['Summary']=[['Field','Value'],['Device serial',serial],['Acquisition','Logical, live, authorized ADB shell'],['All enumerated packages',len(names)],['Collection warnings',len(errors)],['Limitations','No protected app databases, deleted data recovery, or physical image. Raw reports may contain personal information.']]
    def safe(v):
        s=str(v); return "'"+s if s.startswith(('=','+','-','@','\t','\r')) else s
    for name,rows in tables.items():
        with (out/(name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f: csv.writer(f).writerows([[safe(v) for v in row] for row in rows])
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
        from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
        wb=Workbook(); wb.remove(wb.active)
        for name,rows in tables.items():
            ws=wb.create_sheet(name[:31]); ws.freeze_panes='A2'
            for row in rows: ws.append([ILLEGAL_CHARACTERS_RE.sub('',safe(v))[:32767] for v in row])
            for c in ws[1]: c.font=Font(bold=True,color='FFFFFF'); c.fill=PatternFill('solid',fgColor='234361')
            ws.auto_filter.ref=ws.dimensions
            for col in ws.columns: ws.column_dimensions[col[0].column_letter].width=min(85,max(15,max(len(str(c.value or '')) for c in col)+2))
        wb.save(out/'Mobile_Forensic_Report.xlsx')
    except Exception as e: print('Excel unavailable; CSV retained:',e); (out/'Excel_Error.txt').write_text(str(e),encoding='utf-8')
    with (out/'Evidence_Hashes.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.writer(f); w.writerow(['Relative path','SHA256','Bytes'])
        for path in sorted(out.rglob('*')):
            if path.is_file() and path.name!='Evidence_Hashes.csv':
                h=hashlib.sha256()
                with path.open('rb') as src:
                    for chunk in iter(lambda:src.read(1024*1024),b''): h.update(chunk)
                w.writerow([str(path.relative_to(out)),h.hexdigest(),path.stat().st_size])
    print('Reports:',out,'\nCollection warnings:',len(errors))
if __name__=='__main__': main()
