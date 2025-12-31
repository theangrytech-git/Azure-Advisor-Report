*******************************************************************************<br>
<br>
<b>PROJECT NAME:&emsp;&emsp;&emsp;&emsp;&nbsp;Azure Advisor Reporting<br>
CREATED BY:&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;THEANGRYTECH-GIT<br>
REPO:&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;[([Azure Advisor Reporting](https://github.com/theangrytech-git/Azure-Advisor-Report))]<br><br>
DESCRIPTION:</b>&emsp;&emsp;&emsp;&emsp;&emsp;&nbsp;This PowerShell script connects to<br>
Azure using a service principal, retrieves Azure Advisor recommendations for a <br>
subscription, and categorizes them by impact and recommendation type. It generates a<br>
formatted HTML report with summaries and direct Azure Portal links, and can optionally<br>
email the report to specified recipients or save it locally for review.<br>
<br>
The report can either be run locally on your desktop, or as an Azure Runbook.<br>
<br>
<b>Advisor_Locally_Run </b> - Allows you to run it locally from your Desktop using Powershell,<br>
to generate a report which will be emailed to you. Can be run at any point.<br>
You will need to change Lines 23-32 to match your Sendgrid API, Email Addresses, and Subcription details<br>
<br>
<b>Advisor_Azure_Runbook </b> - Can be added as an Azure Runbook, to run on a schedule within a<br>
Azure Automation Account.<br>
You will need to create the Automation Variables from Lines 23-32 and provide your Sendgrid API, Email addresses, and Subcription details<br>
*******************************************************************************<br>
<br>
<b>NOTES:</b><br>
This will require the following to run:<br><br>
<b>Service Principal</b> - needs Reader Permissions on the Subscription<br>
<b>SendGrid API Key</b> - Used to send the email to the recipent. You can use an Azure-based<br>
solution like Azure Communication Services, or an Azure Function with SMTP. But I have<br>
a Sendgrid API so that's what I've built this around.<br>

*******************************************************************************<br>
<br>
This will create a report with the following areas:<br>
<br>
<b>"Summary by Category"</b> - a High-Level look at Hight/Medium and Low risks based on <br>
the following Categories:<br>
<br>
<b>Security</b> – Recommendations to improve the security posture of your resources, reduce<br>
vulnerabilities, and protect against threats and misconfigurations.<br><br>
<b>Reliability</b> – Guidance to increase availability and resilience, helping workloads withstand<br>
failures and recover quickly.<br><br>
<b>Performance</b> – Suggestions to optimize resource performance and responsiveness based on <br>
usage and configuration.<br><br>
<b>Operational Excellence</b> – Best practices to improve manageability, monitoring, governance, and <br>
operational processes.<br><br>
<b>Costs</b> – Recommendations to reduce unnecessary spend by identifying underutilized or <br>oversized resources.<br>

The report will then provide an itemised list for findings in each category for:<br><br>
<b>Priority</b> - High and Medium (Low and Informational is available, but excluded from the Report Output)<br>
<b>Subscription</b> - Friendly Subscription Name<br>
<b>Resource Name</b> - What the name of the resource is<br>
<b>Resource Type</b> - What Resource Type is impacted<br>
<b>Problem</b> - Short explaination of what the problem is, with a clickable link to take you to your Azure Advisor for a step-by-step resolution<br>
<b>Potential Savings</b> - Any possible savings from the change<br>
<b>Last Updated</b> - When the Problem was detected/updated within Azure<br>
<br>
This provides a one-stop report of any recommendations from Azure.<br><br>
It's recommended that this report is run once a month, so you have a monthly report for any Clients/Projects that require it.<br>
<br>
*******************************************************************************<br>
<b>Screenshots</b><br>
*******************************************************************************<br>
<br>
Here's some screenshots of the report, with some details omitted for security purposes:<br>
<br>
![Azure Advisor Categories](Images/Advisor-Categories.jpg)
<br>
*Figure 1: High-Level Azure Advisor Recommendations by Categories*<br>
<br>
![Azure Advisor Categories](Images/Security.jpg)
<br>
*Figure 2: Security Recommendations running in a test subscription*<br>
<br>
![Azure Advisor Categories](Images/Reliability.jpg)
<br>
*Figure 3: Reliability Recommendations running in a test subscription*<br>
<br>
![Azure Advisor Categories](Images/OpExc.jpg)
<br>
*Figure 4: Operational Excellence Recommendations running in a test subscription*<br>