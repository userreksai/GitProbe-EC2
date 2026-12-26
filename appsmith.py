"""Generate a private CE application with one iframe, no embedded secrets."""
import copy,json,sys,re
from pathlib import Path

HERE=Path(__file__).resolve().parent


def make(url=None):
    if url and (".invalid" in url or not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::\d+)?/",url)):
        raise SystemExit("Use the root HTTPS URL of the EC2 frontend, including /")
    html=""
    if not url:
        html=(HERE/"form.html").read_text(encoding="utf8").replace("const DEMO=false;","const DEMO=true;\n"+(HERE/"demo.js").read_text(encoding="utf8"))
        if "{{" in html:
            raise ValueError("Unexpected Appsmith binding")
    name="GitProbe EC2" if url else "GitProbe EC2 Demo"
    pages=[dict(id="Page1",isDefault=True)]
    app=dict(name=name,isPublic=False,pages=pages,publishedPages=pages,
             slug=name.lower().replace(" ","-"),applicationVersion=2,evaluationVersion=2,deleted=False,
             isManualUpdate=False,viewMode=False,appIsExample=False,color="#D5EBE5")
    frame=dict(widgetName="Ec2Request",widgetId="ec2request",parentId="0",key="ec2portal1",type="IFRAME_WIDGET",
        displayName="Iframe",version=1,source=url or "",srcDoc=html,topRow=0,bottomRow=145,leftColumn=0,rightColumn=64,
        parentRowSpace=10,parentColumnSpace=16,renderMode="CANVAS",isVisible=True,isLoading=False,
        animateLoading=True,borderWidth=0,borderOpacity=0,boxShadow="none",borderRadius="0px",
        dynamicBindingPathList=[],dynamicTriggerPathList=[])
    canvas=dict(widgetName="MainContainer",type="CANVAS_WIDGET",widgetId="0",children=[frame],topRow=0,
        bottomRow=1460,minHeight=1460,backgroundColor="none",containerStyle="none",leftColumn=0,rightColumn=1224,
        snapRows=146,snapColumns=64,version=59,canExtend=True,detachFromLayout=True,
        parentRowSpace=1,parentColumnSpace=1,dynamicTriggerPathList=[],dynamicBindingPathList=[])
    layout=dict(id="Page1",viewMode=False,dsl=canvas,layoutOnLoadActions=[],validOnPageLoadActions=True,
                deleted=False,policies=[],userPermissions=[])
    page=dict(name="Page1",slug="page1",layouts=[layout],userPermissions=[],policies=[])
    theme=dict(name="Default",displayName="Modern",isSystemTheme=True,deleted=False)
    return dict(clientSchemaVersion=1,serverSchemaVersion=6,exportedApplication=app,
        pageList=[dict(unpublishedPage=page,publishedPage=copy.deepcopy(page),deleted=False)],
        actionList=[],actionCollectionList=[],datasourceList=[],editModeTheme=theme,publishedTheme=theme,
        updatedResources=dict(actionList=[],pageList=["Page1"],actionCollectionList=[])),html


if __name__=="__main__":
    url=sys.argv[1] if len(sys.argv)>1 else None
    app,html=make(url)
    dest=Path("Appsmith-EC2-Live.json" if url else "Appsmith-EC2-Demo.json")
    dest.write_text(json.dumps(app,ensure_ascii=False,indent=2),encoding="utf8")
    if html:
        Path("EC2-Preview.html").write_text(html,encoding="utf8")
    print(dest)
