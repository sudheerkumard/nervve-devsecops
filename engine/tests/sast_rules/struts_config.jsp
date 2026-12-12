<%@ taglib prefix="s" uri="/struts-tags" %>
<%-- Original test sample for the Struts page rules. --%>
<!-- ruleid: nervve.struts.output-escaping-off -->
<s:property value="comment" escapeHtml="false"/>
<!-- ok: nervve.struts.output-escaping-off -->
<s:property value="comment"/>
<!-- ruleid: nervve.struts.expression-in-tag-attribute -->
<s:textfield name="x" value="%{#parameters.q[0]}"/>
<!-- ok: nervve.struts.expression-in-tag-attribute -->
<s:textfield name="y" value="%{user.name}"/>
