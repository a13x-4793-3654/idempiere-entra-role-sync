CREATE SCHEMA adempiere;
CREATE TABLE adempiere.ad_user (
    ad_user_id numeric(10, 0) PRIMARY KEY,
    ad_client_id numeric(10, 0) NOT NULL,
    ad_org_id numeric(10, 0) NOT NULL,
    createdby numeric(10, 0) NOT NULL,
    updatedby numeric(10, 0) NOT NULL,
    name varchar(60) NOT NULL,
    isactive char(1) NOT NULL DEFAULT 'Y'
);
CREATE TABLE adempiere.ad_client (
    ad_client_id numeric(10, 0) PRIMARY KEY,
    ad_org_id numeric(10, 0) NOT NULL,
    createdby numeric(10, 0) NOT NULL,
    updatedby numeric(10, 0) NOT NULL,
    value varchar(40) NOT NULL,
    name varchar(60) NOT NULL,
    isactive char(1) NOT NULL DEFAULT 'Y'
);
