@echo off
cd /d d:\my_datavul
set PYTHONPATH=d:\my_datavul\.pyfix;d:\my_datavul\baseline
D:\anaconda\python.exe -u experiment_code\_driver_lm.py both >> experiment_code\_driver_lm.out.log 2>&1
