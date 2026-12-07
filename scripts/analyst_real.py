"""Defensive analysis for D01 controlled DLL-loading Event ID 7 dataset.
No attack execution. All evaluation is on provided, labeled telemetry.
"""
import argparse
import json
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score, accuracy_score
import joblib

FEATURES = ['is_signed','load_path_abnormal','hash_mismatch','is_proxy_load']
SCENARIOS = ['Benign','Variant_1','Variant_2','Variant_3']

def scores(y, pred):
    tn,fp,fn,tp=confusion_matrix(y,pred,labels=[0,1]).ravel()
    return dict(n=len(y), TP=int(tp),FP=int(fp),TN=int(tn),FN=int(fn),
                precision=round(float(precision_score(y,pred,zero_division=0)),5),
                recall=round(float(recall_score(y,pred,zero_division=0)),5),
                f1=round(float(f1_score(y,pred,zero_division=0)),5),
                FPR=round(float(fp/(fp+tn)),5) if (fp+tn) else None,
                accuracy=round(float(accuracy_score(y,pred)),5))

def load(path):
    d=pd.read_csv(path)
    mandatory=['ProcessId','scenario','label','DllName','UtcTime']+FEATURES
    missing=set(mandatory)-set(d.columns)
    if missing:raise ValueError(f'Missing fields: {sorted(missing)}')
    for c in FEATURES+['label']:
        d[c]=pd.to_numeric(d[c],errors='raise').astype(int)
        if not d[c].isin([0,1]).all():raise ValueError(f'Invalid binary feature: {c}')
    if d[mandatory].isna().any().any():raise ValueError('Nulls in required data')
    # Experimental process runs. ProcessId reuse in wider datasets needs boot/time-aware run IDs.
    gs=d.groupby('ProcessId')['scenario'].apply(lambda x:sorted(set(x)&set(SCENARIOS)))
    if not gs.apply(len).eq(1).all():
        raise ValueError('ProcessId does not uniquely identify a controlled run; request explicit run_id')
    run_types=gs.map(lambda x:x[0])
    if d['ProcessId'].nunique()<8:raise ValueError('Not enough independent runs')
    return d,run_types

def split_stratified_runs(run_types,test_fraction=0.30,seed=42):
    rng=np.random.default_rng(seed)
    train_ids=[];test_ids=[]
    for scenario in SCENARIOS:
        ids=run_types.index[run_types==scenario].to_numpy().copy()
        if len(ids)<2:raise ValueError(f'Need at least two independent runs of {scenario}')
        rng.shuffle(ids)
        ntest=max(1,min(len(ids)-1,round(len(ids)*test_fraction)))
        test_ids.extend(ids[:ntest]);train_ids.extend(ids[ntest:])
    return train_ids,test_ids

def rules(d):
    # Naive baseline intentionally demonstrates unsigned third-party false positives.
    naive=((d.is_signed==0)&(d.load_path_abnormal==1)).astype(int)
    # The PoC's expected hash is an externally maintained known-good hash.
    # is_proxy_load must come from independently parsed telemetry context, not the scenario/label.
    improved=((d.hash_mismatch==1)|(d.is_proxy_load==1)).astype(int)
    return naive,improved

def fit_model(name,train,features):
    kwargs=dict(random_state=42,min_samples_leaf=2,class_weight='balanced')
    if name=='DecisionTree':m=DecisionTreeClassifier(max_depth=4,**kwargs)
    else:m=RandomForestClassifier(n_estimators=200,max_depth=5,n_jobs=-1,**kwargs)
    m.fit(train[features],train.label)
    return m

def main():
    p=argparse.ArgumentParser();p.add_argument('--input',required=True);p.add_argument('--output',default='real_results');p.add_argument('--test-size',type=float,default=.3);a=p.parse_args()
    out=Path(a.output);out.mkdir(parents=True,exist_ok=True)
    if not 0<a.test_size<1:raise ValueError('test-size must be between 0 and 1')
    d,runs=load(a.input)
    tr_ids,te_ids=split_stratified_runs(runs,a.test_size)
    train=d[d.ProcessId.isin(tr_ids)].copy();test=d[d.ProcessId.isin(te_ids)].copy()
    assert not set(tr_ids)&set(te_ids)
    report=[];pred=test[['UtcTime','ProcessId','scenario','DllName','label']].copy()
    for name,pp in zip(['NaiveUnsignedPath','RuleBased'],rules(test)):
        report.append(dict(detector=name,**scores(test.label,pp)));pred[name]=pp.to_numpy()
    models={}
    for name in ['DecisionTree','RandomForest']:
        m=fit_model(name,train,FEATURES);models[name]=m
        pp=m.predict(test[FEATURES]);report.append(dict(detector=name,**scores(test.label,pp)))
        pred[name]=pp;joblib.dump({'model':m,'features':FEATURES,'warning':'Lab-controlled data only'},out/f'{name}.joblib')
        pd.DataFrame({'feature':FEATURES,'importance':m.feature_importances_}).sort_values('importance',ascending=False).to_csv(out/f'{name}_importance.csv',index=False)
    res=pd.DataFrame(report);res.to_csv(out/'metrics.csv',index=False)
    pred.to_csv(out/'test_predictions.csv',index=False)
    abl=[]
    for drop in ['NONE']+FEATURES:
        ff=[f for f in FEATURES if f!=drop]
        m=fit_model('RandomForest',train,ff)
        abl.append(dict(removed_feature=drop,**scores(test.label,m.predict(test[ff]))))
    pd.DataFrame(abl).to_csv(out/'ablation.csv',index=False)
    by=[]
    for scenario,sub in pred.groupby('scenario'):
        for name in res.detector:
            yy=sub.label.to_numpy();pp=sub[name].to_numpy()
            by.append(dict(scenario=scenario,detector=name,n=len(sub),correct=int((yy==pp).sum()),errors=int((yy!=pp).sum()),positives_predicted=int(pp.sum())))
    pd.DataFrame(by).to_csv(out/'scenario_breakdown.csv',index=False)
    fig,ax=plt.subplots(figsize=(9,4.7));x=np.arange(len(res));w=.25
    for k,m in enumerate(['precision','recall','f1']):ax.bar(x+(k-1)*w,res[m],width=w,label=m)
    ax.set_xticks(x,res.detector,rotation=20,ha='right');ax.set_ylim(0,1.05);ax.set_ylabel('Score');ax.legend();fig.tight_layout();fig.savefig(out/'metrics.png',dpi=160);plt.close(fig)
    meta={'total_records':len(d),'total_runs':len(runs),'train_rows':len(train),'test_rows':len(test),'train_runs':len(tr_ids),'test_runs':len(te_ids),'train_scenario_runs':runs.loc[tr_ids].value_counts().to_dict(),'test_scenario_runs':runs.loc[te_ids].value_counts().to_dict(), 'scenario_rows':d.scenario.value_counts().to_dict(),'positive_rows':int(d.label.sum()),'source_file':str(a.input),'limitations':['ProcessId used as run identifier only after verifying single experimental session','Only four controlled scenarios; repeated fixed DLL hashes may make metrics optimistic','is_proxy_load and hash_mismatch are engineered fields; must document independent derivation','No Sysmon/Defender baseline alerts provided','Reported scores are event-level, not incident-level']}
    (out/'metadata.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2),encoding='utf-8')
    print(res.to_string(index=False));print('\nAblation:\n',pd.DataFrame(abl).to_string(index=False));print('\nOutput:',out.resolve())
if __name__=='__main__':main()
