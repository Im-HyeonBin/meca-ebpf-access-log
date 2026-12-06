#!/bin/bash
# Seed OpenEMR with patients carrying RRN-format SSN + phone (PII for the masking demo).
DB(){ sudo docker exec -i meca-mysql-1 mariadb -uroot -proot openemr -e "$1" 2>&1; }
DB "DELETE FROM patient_data WHERE pid IN (1,2,3);"
DB "INSERT INTO patient_data (pid,pubpid,fname,lname,DOB,sex,ss,phone_home,street,city,\`date\`,uuid) VALUES
 (1,'P0001','Gildong','Hong','1990-01-01','Male','900101-1234567','010-1234-5678','1 Gangnam-daero','Seoul',NOW(),UNHEX(REPLACE(UUID(),'-',''))),
 (2,'P0002','Younghee','Kim','1985-06-15','Female','850615-2345678','010-2345-6789','2 Teheran-ro','Seoul',NOW(),UNHEX(REPLACE(UUID(),'-',''))),
 (3,'P0003','Cheolsu','Lee','1992-12-03','Male','921203-1456789','010-3456-7890','3 Sejong-daero','Seoul',NOW(),UNHEX(REPLACE(UUID(),'-','')));"
echo "== patient count =="
DB "SELECT pid,fname,lname,ss,phone_home FROM patient_data WHERE pid IN (1,2,3);"
